"""Round-9 M2 (spec C6 sweep): no handler writes an archive-entry-named
file outside its scratch/output directory.

Each test builds a zip whose entry name carries a traversal segment and
drives the handler that reads it. The pre-C6 defect was the outline
handler's `scratch / stem / name` join; the other sites already use
`Path(name).name` (basename). The sweep keeps them that way: whatever
lands, it must land under the tool's scratch directory (data_dir).
"""

from __future__ import annotations

import zipfile
from pathlib import Path

from android_re_mcp.handlers.device import DeviceHandler
from android_re_mcp.handlers.native import _extract_native_libs
from android_re_mcp.paths import data_dir


def _zip_with(path: Path, entries: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return path


def _assert_contained(tag: str, test_root: Path) -> list[Path]:
    """Every file named *tag* under the test's own root must live under the
    scratch dir. Scoped to the test root so an earlier run's isolated home
    cannot pollute the check."""
    found = [p for p in test_root.rglob(tag) if p.is_file()]
    outside = [p for p in found if data_dir() not in p.parents]
    assert not outside, f"escaped files: {outside}"
    return found


def test_apk_build_check_does_not_extract_a_traversal_dex(tmp_path, monkeypatch):
    from android_re_mcp.handlers.apkops import ApkOpsHandler
    from android_re_mcp.handlers import apkops as apkops_mod

    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "dexfile-cli.jar").write_bytes(b"PK\x03\x04")  # only the gate matters
    monkeypatch.setattr(apkops_mod, "tools_dir", lambda: tools)
    monkeypatch.setattr(apkops_mod.shutil, "which", lambda cmd: "/usr/bin/java" if cmd == "java" else None)
    apk = _zip_with(tmp_path / "evil.apk", {
        "AndroidManifest.xml": b"\x03\x00\x08\x00" + b"\x00" * 8,
        "classes/../../evil-buildcheck.dex": b"ATTACKER",
    })
    result = ApkOpsHandler().apk_build_check({"apk_path": str(apk)})
    assert result["status"] == "ok", result
    found = _assert_contained("evil-buildcheck.dex", tmp_path)
    assert not found, "Android loads only classesN.dex at the root, so nothing else is checked"
    assert "NO_DEX_ENTRIES" in [w["code"] for w in result["output"]["warnings"]]


def test_hermes_bundle_extraction_lands_inside_scratch(tmp_path):
    apk = _zip_with(tmp_path / "h.apk", {
        "assets/../../evil-hermes.bundle": b"\x00" * 16,
    })
    dst = DeviceHandler()._extract_hermes_bundle(apk)
    assert dst is not None
    assert data_dir() in dst.parents, f"{dst} is outside the scratch dir"
    found = _assert_contained("evil-hermes.bundle", tmp_path)
    assert found and all(p.parent == dst.parent for p in found)


def test_native_lib_extraction_lands_inside_scratch(tmp_path):
    apk = _zip_with(tmp_path / "n.apk", {
        "lib/arm64-v8a/../../evil-native.so": b"\x7fELF",
    })
    files = _extract_native_libs(str(apk), "arm64-v8a")
    assert not files, "hostile traversal entries must not be extracted"
    assert _assert_contained("evil-native.so", tmp_path) == []


def test_native_lib_extraction_rejects_decoy_paths_and_name_collisions(tmp_path):
    """`assets/lib/<abi>/x.so` and a duplicate basename must not replace the
    real `lib/<abi>` payload."""
    real = b"\x7fELF-real"
    decoy = b"\x7fELF-decoy"
    apk = _zip_with(tmp_path / "decoy.apk", {
        "lib/arm64-v8a/libcore.so": real,
        "assets/lib/arm64-v8a/libcore.so": decoy,
        "lib/arm64-v8a/sub/libcore.so": decoy,
        "lib/arm64-v8a/../../evil.so": decoy,
    })
    files = _extract_native_libs(str(apk), "arm64-v8a")
    assert len(files) == 1, [p.name for p in files]
    assert files[0].read_bytes() == real
    assert all(data_dir() in p.parents for p in files)
