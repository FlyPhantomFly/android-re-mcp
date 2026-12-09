"""flutter_version: the engine-commit table and the commit lookup (pass-2 F-25).

GROUND_TRUTH is bin/internal/engine.version at each flutter/flutter tag
(``git show <tag>:bin/internal/engine.version``), read from GitHub on 2026-12-04.
It is deliberately a separate copy: the test pins the handler's table to the
upstream values instead of re-reading the table it checks.
"""

import pytest

from android_re_mcp.handlers.flutter import FlutterHandler, _ENGINE_TO_SDK

GROUND_TRUTH = {
    "3.19.0": "04817c99c9fd4956f27505204f7e344335810aed",
    "3.16.9": "f40e976bedff57e69e1b3d89a7c2a3c617a03dad",
    "3.16.0": "74d16627b940bb15e50891f82cad6c3e3465bd6d",
    "3.13.9": "0545f8705df301877d787107bac1a6e9fc9ee1ad",
    "3.10.6": "cdbeda788a293fa29665dc3fa3d6e63bd221cb0d",
    "3.7.12": "1a65d409c7a1438a34d21b60bf30a6fd5db59314",
    "3.3.10": "3316dd8728419ad3534e3f6112aa6291f587078a",
    "2.10.5": "57d3bac3dd5cb5b0e464ab70e7bc8a0d8cf083ab",
    "2.8.1": "890a5fca2e34db413be624fc83aeea8e61d42ce6",
    # A2 rows, each from `git show <tag>:bin/internal/engine.version`
    # (evidence/A2/engine_versions.txt); the last patch release of every
    # stable minor from 3.22 up to the current latest.
    "3.22.3": "235db911ba279722f5e685f38b0ed30fa7e8570a",
    "3.24.5": "a18df97ca57a249df5d8d68cd0820600223ce262",
    "3.27.4": "82bd5b7209295a5b7ff8cae0df96e7870171e3a5",
    "3.29.3": "cf56914b326edb0ccb123ffdc60f00060bd513fa",
    "3.32.8": "ef0cd000916d64fa0c5d09cc809fa7ad244a5767",
    "3.35.7": "035316565ad77281a75305515e4682e6c4c6f7ca",
    "3.38.10": "cafcda5721a78a7884db92f13c5e89f7643d52dd",
    "3.41.9": "42d3d75a56efe1a2e9902f52dc8006099c45d937",
    "3.44.9": "5a2a6a42cce67f965cf540fcecf616faca624aa1",
    "3.47.9": "89c39edfdfae2949f6806e4a315c0c08522238b7",
    "3.50.2": "243fd893673d44defeb76ee3f6d310a5f386b419",
}


def _lib(*strings: bytes) -> bytes:
    """A stand-in libflutter.so: an ELF magic plus NUL-separated strings."""
    return b"\x7fELF" + b"\x00" * 60 + b"\x00".join(strings) + b"\x00"


def _analyze(tmp_path, blob: bytes) -> dict:
    so = tmp_path / "libflutter.so"
    so.write_bytes(blob)
    result = FlutterHandler().flutter_version({"so_path": str(so)})
    assert result["status"] == "ok"
    return result["output"]


def test_table_is_exactly_the_upstream_ground_truth():
    assert _ENGINE_TO_SDK == {commit: version for version, commit in GROUND_TRUTH.items()}


@pytest.mark.parametrize("version,commit", sorted(GROUND_TRUTH.items()))
def test_known_engine_commit_maps_to_its_release(tmp_path, version, commit):
    out = _analyze(tmp_path, _lib(commit.encode()))
    assert out["engine_commit"] == commit
    assert out["flutter_sdk_version"] == version


def test_a_seven_char_prefix_no_longer_names_a_release(tmp_path):
    # f40e976 is the start of the 3.16.9 engine; the old table keyed 7-char
    # prefixes and labelled it 3.7.12. A different commit with that prefix is unknown.
    out = _analyze(tmp_path, _lib(b"f40e976" + b"0" * 33))
    assert out["flutter_sdk_version"] == "unknown (commit: f40e976)"


def test_unknown_commit_is_reported_with_the_commit(tmp_path):
    out = _analyze(tmp_path, _lib(b"ab" * 20))
    assert out["engine_commit"] == "ab" * 20
    assert out["flutter_sdk_version"] == "unknown (commit: abababa)"


def test_known_commit_beats_an_earlier_unrelated_hash(tmp_path):
    out = _analyze(tmp_path, _lib(b"1" * 40, GROUND_TRUTH["3.16.9"].encode()))
    assert out["engine_commit"] == GROUND_TRUTH["3.16.9"]
    assert out["flutter_sdk_version"] == "3.16.9"


def test_a_3_47_9_binary_resolves_through_its_engine_version_row(tmp_path):
    """A2, live shape: a current release's stripped libflutter.so carries the
    content-hash stamp FIRST (8df24be…, which is in no tag), then its
    engine.version (89c39edf…), then junk 40-hex runs. The scan must pick the
    table hit, not the first run — this is exactly kitchenowl_126/vernet_78."""
    blob = _lib(
        b"8df24be66531469e576a806749a0202ae26b8d08",   # content-hash stamp, no tag
        GROUND_TRUTH["3.47.9"].encode(),               # engine.version, in the table
        b"8" * 40,                                     # junk
        b"80743bd43fd5b38fedc503308e7a652e23d3ec93",   # skia/dart-era stamp
        b"97a699bf4812a18fb657c2779f5296a4ab2694d2",
    )
    out = _analyze(tmp_path, blob)
    assert out["flutter_sdk_version"] == "3.47.9"
    assert out["engine_commit"] == GROUND_TRUTH["3.47.9"]


def test_a_hex_run_longer_than_forty_is_not_a_commit(tmp_path):
    # a 42-hex run (a SHA-256 digest, say) that merely starts with a real commit
    out = _analyze(tmp_path, _lib(GROUND_TRUTH["3.19.0"].encode() + b"ab"))
    assert out["engine_commit"] is None
    assert out["flutter_sdk_version"] is None


# ── F-40: exact libflutter.so entry, and the real Dart snapshot magic ─────────

def _apk(tmp_path, entries: dict[str, bytes]):
    import zipfile

    path = tmp_path / "app.apk"
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


def test_apk_fallback_takes_only_an_exact_libflutter_entry(tmp_path):
    real = _lib(GROUND_TRUTH["3.19.0"].encode())
    decoy = _lib(GROUND_TRUTH["2.8.1"].encode())
    apk = _apk(tmp_path, {"lib/arm64-v8a/libflutter.so.bak": decoy, "assets/libflutter.so": decoy,
                          "lib/x86_64/libflutter.so": real})
    result = FlutterHandler().flutter_version({"apk_path": str(apk), "abi": "arm64-v8a"})
    assert result["status"] == "ok"
    assert result["output"]["source"] == "lib/x86_64/libflutter.so"
    assert result["output"]["flutter_sdk_version"] == "3.19.0"


def test_apk_with_only_look_alike_entries_has_no_libflutter(tmp_path):
    apk = _apk(tmp_path, {"lib/arm64-v8a/libflutter.so.bak": _lib(b"ab" * 20)})
    result = FlutterHandler().flutter_version({"apk_path": str(apk)})
    assert result["status"] == "error"
    assert "libflutter.so not found" in result["error"]


def test_dart_snapshot_info_knows_only_the_real_magic(tmp_path):
    handler = FlutterHandler()
    real = tmp_path / "vm_snapshot_data"
    real.write_bytes(bytes.fromhex("f5f5dcdc") + b"\x00" * 64)
    out = handler.dart_snapshot_info({"so_path": str(real)})["output"]
    assert "0xdcdcf5f5" in out["snapshot_magic"]
    assert out["snapshot_offset"] == 0
    # the two other "magics" the old table listed (and labelled with Dart version ranges) are not Dart's
    for invented in ("dcdcdcdc", "dcadbeef"):
        fake = tmp_path / f"fake_{invented}"
        fake.write_bytes(bytes.fromhex(invented) + b"\x00" * 64)
        # not recognised as Dart: with no ELF header and no _kDart* name either, that is an error (pass-6 F-104)
        out = handler.dart_snapshot_info({"so_path": str(fake)})
        assert out["status"] == "error" and "Dart snapshot" in out["error"]


def test_dart_snapshot_info_finds_a_merged_dart_3_13_libapp(tmp_path):
    """F-61: current gen_snapshot puts the merged _kDartSnapshotData at file
    offset 0x2c0 (704) in a real libapp.so — beyond the old 512-byte scan
    window, and its _kDart* names are symbols in .dynstr, not section names.
    A real kitchenowl_126 libapp.so reported snapshot_magic null / kind
    unknown while the magic and the symbols are both in the file."""
    handler = FlutterHandler()
    # ELF header, then the dynamic-header gap, then the snapshot header at
    # 704, then a .dynstr-like tail carrying the merged symbol names.
    libapp = (b"\x7fELF" + b"\x00" * 700
              + bytes.fromhex("f5f5dcdc") + b"\x00" * 600
              + b"_kDartSnapshotData\x00_kDartSnapshotText\x00")
    f = tmp_path / "libapp.so"
    f.write_bytes(libapp)
    out = handler.dart_snapshot_info({"so_path": str(f)})["output"]
    assert "0xdcdcf5f5" in out["snapshot_magic"]
    assert out["snapshot_offset"] == 704
    assert out["snapshot_kind"] == "AOT ELF"
    assert "_kDartSnapshotData" in out["aot_sections_found"]


def test_dart_snapshot_info_no_magic_still_honest(tmp_path):
    handler = FlutterHandler()
    f = tmp_path / "libapp.so"
    f.write_bytes(b"\x7fELF" + b"\x00" * 2000)  # ELF but no snapshot content
    out = handler.dart_snapshot_info({"so_path": str(f)})["output"]
    assert out["snapshot_magic"] is None
    assert out["snapshot_offset"] is None
    assert out["snapshot_kind"] == "unknown"


def test_dart_snapshot_info_refuses_a_file_with_no_dart_markers(tmp_path):
    """pass-6 F-104: no ELF header, no magic, no _kDart* name: not a Dart snapshot, so not ok."""
    f = tmp_path / "libapp.so"
    f.write_bytes(b"PK\x03\x04" + b"\x11" * 2000)
    out = FlutterHandler().dart_snapshot_info({"so_path": str(f)})
    assert out["status"] == "error"
    assert out["is_elf"] is False and out["size_bytes"] == 2004


def test_dart_snapshot_info_keeps_the_zeroed_header_warning(tmp_path):
    f = tmp_path / "libapp.so"
    f.write_bytes(b"\x00" * 2000)
    out = FlutterHandler().dart_snapshot_info({"so_path": str(f)})
    assert out["status"] == "ok" and out["output"]["header_wiped"] is True
    assert "zShield" in out["output"]["warnings"][0]


# ── F-65: a release outside the table lists its candidates ───────────────────

STAMP = b"8df24be66531469e576a806749a0202ae26b8d08"   # the build stamp: in no flutter tag
NEW_ENGINE = b"0123456789abcdef0123456789abcdef01234567"  # an engine.version this table does not have yet


def test_an_unlisted_release_lists_every_candidate(tmp_path):
    """Live shape of a release the table lacks: the stamp comes first and is the reported commit, which
    names no release; the real engine.version is 2nd. The caller gets all of them, in file order."""
    out = _analyze(tmp_path, _lib(STAMP, NEW_ENGINE, b"8" * 40, STAMP))
    assert out["engine_commit"] == STAMP.decode()
    assert out["flutter_sdk_version"] == "unknown (commit: 8df24be)"
    assert out["engine_commit_candidates"] == [STAMP.decode(), NEW_ENGINE.decode(), "8" * 40]


def test_a_table_hit_needs_no_candidate_list(tmp_path):
    out = _analyze(tmp_path, _lib(STAMP, GROUND_TRUTH["3.47.9"].encode()))
    assert out["flutter_sdk_version"] == "3.47.9"
    assert "engine_commit_candidates" not in out


def test_a_single_unknown_commit_has_no_candidate_list(tmp_path):
    assert "engine_commit_candidates" not in _analyze(tmp_path, _lib(b"ab" * 20))


def test_the_candidate_list_is_capped(tmp_path):
    runs = [f"{i:040x}".encode() for i in range(1, 30)]
    assert len(_analyze(tmp_path, _lib(*runs))["engine_commit_candidates"]) == 8
