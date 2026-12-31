"""rasp_identify finds a packer/RASP loader stub class in the primary DEX (RSK-1).

The .so-basename and native-inventory strategies miss a packer whose native
library is renamed or stripped, and apkid is often absent (CI and default
installs have none). A stub class left in classes.dex is a second,
apkid-independent signal. The descriptors scanned for are literal class strings
from APKiD 3.2.0's packer rules; this test builds a minimal APK carrying one.
"""

import struct
import zipfile
from pathlib import Path

from android_re_mcp.handlers import rasp as rasp_mod
from android_re_mcp.handlers.rasp import _PACKER_DEX_CLASSES, RaspHandler

NOTESDEMO = Path(__file__).parent / "fixtures" / "notesdemo.apk"
LEGU = "Lcom/tencent/StubShell/TxAppEntry;"


def _dex_bytes(*descriptors: str) -> bytes:
    """A byte blob that opens like a DEX (magic + a plausible size) and carries
    each descriptor as a string, enough for a substring scan."""
    body = b"\x00".join(d.encode("ascii") for d in descriptors) + b"\x00"
    head = b"dex\n035\x00" + struct.pack("<I", 0) + b"\x00" * 24
    return head + body


def _apk_with_dex(path: Path, dex_name: str, data: bytes) -> str:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"\x00")
        zf.writestr(dex_name, data)
    return str(path)


def _no_apkid(monkeypatch):
    # Keep the test hermetic: do not let a host apkid add or remove signals.
    monkeypatch.setattr(rasp_mod, "find_cli", lambda name: None)


def test_legu_stub_class_in_classes_dex_is_detected(tmp_path, monkeypatch):
    _no_apkid(monkeypatch)
    apk = _apk_with_dex(tmp_path / "legu.apk", "classes.dex", _dex_bytes(LEGU))
    out = RaspHandler().rasp_identify({"apk_path": apk})["output"]
    legu = [d for d in out["detected"] if d["vendor"] == "Tencent Legu (乐固)"]
    assert legu, out["detected"]
    assert legu[0]["kind"] == "packer"
    assert legu[0]["confidence"] == "high"
    assert legu[0]["signals"] == [f"dex:{LEGU}"]
    assert out["protection_tier"] == "protected"


def test_stub_class_in_a_secondary_dex_is_detected(tmp_path, monkeypatch):
    _no_apkid(monkeypatch)
    apk = _apk_with_dex(tmp_path / "legu2.apk", "classes3.dex", _dex_bytes(LEGU))
    out = RaspHandler().rasp_identify({"apk_path": apk})["output"]
    assert any(d["vendor"] == "Tencent Legu (乐固)" for d in out["detected"])


def test_nested_dex_path_is_not_scanned(tmp_path, monkeypatch):
    # assets/foo/classes.dex is resources, not a loaded dex — ART ignores it.
    _no_apkid(monkeypatch)
    apk = _apk_with_dex(tmp_path / "nested.apk", "assets/x/classes.dex", _dex_bytes(LEGU))
    out = RaspHandler().rasp_identify({"apk_path": apk})["output"]
    assert not any(d["vendor"] == "Tencent Legu (乐固)" for d in out["detected"])
    assert out["protection_tier"] == "none"


def test_clean_apk_matches_no_stub_class(monkeypatch):
    _no_apkid(monkeypatch)
    out = RaspHandler().rasp_identify({"apk_path": str(NOTESDEMO)})["output"]
    labels = set(_PACKER_DEX_CLASSES)
    assert not any(d["vendor"] in labels for d in out["detected"]), out["detected"]


def test_appsealing_stub_class_is_rasp_tier_enterprise(tmp_path, monkeypatch):
    _no_apkid(monkeypatch)
    desc = _PACKER_DEX_CLASSES["AppSealing (INKA Entworks)"][1][0]
    apk = _apk_with_dex(tmp_path / "as.apk", "classes.dex", _dex_bytes(desc))
    out = RaspHandler().rasp_identify({"apk_path": apk})["output"]
    appsealing = [d for d in out["detected"] if d["vendor"] == "AppSealing (INKA Entworks)"]
    assert appsealing and appsealing[0]["kind"] == "rasp"
    assert out["protection_tier"] == "enterprise"  # a RASP kind is enterprise
