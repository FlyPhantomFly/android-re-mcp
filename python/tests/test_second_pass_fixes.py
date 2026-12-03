"""Second-pass audit fixes, each pinned by the defect it fixed.

- smali_patch matched method_name on any substring of the header line, so
  ``isRooted`` also patched ``isRootedDevice`` and a descriptor could
  carry the searched name; now the match is the exact ``name(`` site and
  the reported occurrence count is scoped to the method.
- find_urls bare-domain candidates had no right-hand boundary (class
  names like ``Enum.Com`` matched) and dropped subdomain labels
  (``tracker.example.io`` reported as ``example.io``); package-root
  spellings (java.io, com.google...) are filtered as non-hostnames.
- search_strings ignored rg's exit code (an invalid regex reported
  ``ok`` with zero matches) and dropped non-UTF-8 matches.
- native_exports' pure-Python fallback listed imports (st_shndx == 0);
  now only defined FUNC/OBJECT symbols are exports, matching the
  readelf path.

Jar-free.
"""

from __future__ import annotations

import shutil

import pytest

from android_re_mcp.handlers import static as static_mod
from android_re_mcp.handlers.patcher import PatcherHandler
from android_re_mcp.handlers.static import StaticHandler


# ── smali_patch: exact method-name matching ──────────────────────────────

_SMALI = (
    ".class public Lcom/example/Guard;\n"
    ".super Ljava/lang/Object;\n\n"
    "# isRooted checks the device\n"
    ".method public isRooted()Z\n"
    "    .locals 2\n"
    '    const-string v0, "su"\n'
    '    const-string v1, "su"\n'
    "    return v0\n"
    ".end method\n\n"
    ".method public isRootedDevice(Ljava/lang/String;)Z\n"
    "    .locals 1\n"
    '    const-string v0, "su"\n'
    "    return v0\n"
    ".end method\n"
)


def _smali_tree(tmp_path):
    root = tmp_path / "smali"
    d = root / "com" / "example"
    d.mkdir(parents=True)
    (d / "Guard.smali").write_text(_SMALI)
    return root, d / "Guard.smali"


def test_method_patch_scopes_to_the_exact_name(tmp_path):
    root, smali = _smali_tree(tmp_path)
    out = PatcherHandler().smali_patch({
        "smali_dir": str(root), "class_name": "com.example.Guard",
        "search": "su", "replace": "nope", "method_name": "isRooted"})
    assert out["status"] == "ok"
    assert out["output"]["occurrences_found"] == 2, out["output"]
    text = smali.read_text()
    assert text.count("nope") == 2
    device_block = text.split(".method public isRootedDevice", 1)[1]
    assert 'const-string v0, "su"' in device_block, "isRootedDevice was patched too"
    # the longer method's name and its descriptor are intact
    assert ".method public isRootedDevice(Ljava/lang/String;)Z" in text


def test_method_name_in_a_descriptor_selects_nothing(tmp_path):
    """`String` appears in isRootedDevice's descriptor — that must not make
    it the patch target."""
    root, smali = _smali_tree(tmp_path)
    before = smali.read_text()
    out = PatcherHandler().smali_patch({
        "smali_dir": str(root), "class_name": "com.example.Guard",
        "search": "v0", "replace": "vX", "method_name": "String"})
    assert out["status"] == "ok"
    assert out["output"]["occurrences_found"] == 0
    assert out["output"]["patched"] is False
    assert smali.read_text() == before, "a descriptor substring selected a method"


def test_unknown_method_patches_nothing(tmp_path):
    root, smali = _smali_tree(tmp_path)
    before = smali.read_text()
    out = PatcherHandler().smali_patch({
        "smali_dir": str(root), "class_name": "com.example.Guard",
        "search": "su", "replace": "nope", "method_name": "notThere"})
    assert out["status"] == "ok"
    assert out["output"]["occurrences_found"] == 0
    assert out["output"]["patched"] is False
    assert smali.read_text() == before


# ── smali_patch: _find_smali follows runtime dex order ───────────────────

def test_find_smali_numeric_dex_order(tmp_path):
    """classes10 must be searched after classes2: the loader resolves the
    class from classes2 first, so a patch had to land there."""
    root = tmp_path / "out"
    rel = "com/example/Dup.smali"
    for d in ("smali_classes2", "smali_classes9", "smali_classes10"):
        (root / d / "com/example").mkdir(parents=True)
        (root / d / rel).write_text(f".class public Lcom/example/Dup;\n# {d}\n")
    found = PatcherHandler()._find_smali(root, "com.example.Dup")
    assert found is not None and "smali_classes2" in found.parts
    # and with the primary dex present, it wins
    (root / "smali" / "com/example").mkdir(parents=True)
    (root / "smali" / rel).write_text(".class public Lcom/example/Dup;\n")
    found = PatcherHandler()._find_smali(root, "com.example.Dup")
    assert found is not None and found.parent.parent.parent.name == "smali"


# ── find_urls: boundaries and host-likeness ──────────────────────────────

@pytest.mark.parametrize("candidate,expected", [
    ("analytics.tiktok.com", True),
    ("google.com", True),
    ("example.io", True),
    ("java.io", False),
    ("androidx.app", False),
    ("kotlin.co", False),
    ("Dispatchers.IO", False),          # class fragment, not lowercase
    ("com.google.android.wearable.app", False),  # reversed package root
    ("cache.info", False),              # SDK config label
])
def test_host_like(candidate, expected):
    assert static_mod._host_like(candidate) is expected


def test_url_regex_keeps_subdomains_and_right_boundary():
    m = static_mod._URL_RE
    # scheme URL survives intact
    text = 'connect "https://api.tracker.example.io/v1" now'
    assert "https://api.tracker.example.io/v1" in m.findall(text)
    # bare domain keeps its subdomain and stops at punctuation
    assert "tracker.example.io" in m.findall("host=tracker.example.io;port=8080")
    # the shorter suffix is not a second, truncated match
    bare = m.findall("host=tracker.example.io;port=8080")
    assert bare.count("example.io") == 0
    # no right-hand boundary: `example.comClass` must not match
    assert m.findall("value=example.comClass;") == []


# ── search_strings: rg exit code and non-UTF-8 matches ───────────────────

requires_rg = pytest.mark.skipif(shutil.which("rg") is None,
                                 reason="ripgrep not installed")


@requires_rg
def test_search_strings_reports_rg_errors(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    (work / "a.txt").write_text("hello\n")
    out = StaticHandler().search_strings({"path": str(work), "pattern": "[invalid("})
    assert out["status"] == "error"
    assert "rg failed" in out["error"]
    assert "regex parse error" in out["error"]


@requires_rg
def test_search_strings_includes_non_utf8_matches(tmp_path):
    f = tmp_path / "bin.txt"
    f.write_bytes(b"plain\n\xff\xfeinvalid\x00more\n")
    out = StaticHandler().search_strings({"path": str(tmp_path), "pattern": "invalid"})
    assert out["status"] == "ok"
    assert out["output"]["total"] == 1
    assert "invalid" in out["output"]["matches"][0]["text"]


@requires_rg
def test_search_strings_still_finds_plain_matches(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    (work / "a.txt").write_text("needle here\n")
    out = StaticHandler().search_strings({"path": str(work), "pattern": "needle"})
    assert out["status"] == "ok"
    assert out["output"]["total"] == 1
    assert out["output"]["matches"][0]["file"].endswith("a.txt")


# ── native_exports: the pure-Python fallback reports exports only ────────

def _elf64_with_import_and_func(path):
    """ELF64 dynsym with a named undefined symbol (an import) first and one
    defined FUNC second — the shape of a real .so's dynamic symbol table."""
    import struct

    dynstr = b"\0imported_fn\0real_fn\0"
    undef = struct.pack("<IBBHQQ", 1, 0, 0, 0, 0, 0)      # name "imported_fn", shndx 0
    func = struct.pack("<IBBHQQ", 13, 0x12, 0, 1, 0x1000, 8)  # name "real_fn", defined
    dynsym = undef + func
    sh_size = 64
    header_size = 64
    off_dynstr = header_size
    off_dynsym = off_dynstr + len(dynstr)
    shoff = off_dynsym + len(dynsym)

    def sh(sh_type, offset, size, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", 0, sh_type, 0, 0, offset, size,
                           link, 0, 1, entsize)

    sections = [
        b"\0" * sh_size,                              # 0: SHN_UNDEF
        sh(3, off_dynstr, len(dynstr)),               # 1: .dynstr
        sh(11, off_dynsym, len(dynsym), link=1, entsize=24),  # 2: .dynsym
    ]
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    ehdr = ident + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 0, shoff, 0,
                               64, 0, 0, sh_size, len(sections), 0)
    assert len(ehdr) == header_size
    path.write_bytes(ehdr + dynstr + dynsym + b"".join(sections))


def test_native_exports_fallback_skips_imports_and_types(tmp_path):
    from android_re_mcp.handlers.native import NativeHandler

    so = tmp_path / "libtyped.so"
    _elf64_with_import_and_func(so)
    exports = NativeHandler()._parse_elf_exports(so)
    # `imported_fn` is an undefined symbol (an import) and was reported as
    # an export before the fix; only the defined FUNC may remain, typed.
    assert [(e["name"], e["type"]) for e in exports] == [("real_fn", "FUNC")]
    assert exports[0]["bind"] == "GLOBAL"
    assert exports[0]["size"] == "8"
    assert exports[0]["address"] == 0x1000
