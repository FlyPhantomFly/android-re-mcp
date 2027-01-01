"""GAP-21: manifest_parse include_surface reports the manifest's attack surface.

The fixture is a real aapt2 build (tests/fixtures/build_manifest_surface.sh, provenance beside it), read
through androguard the way the tool reads any APK.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from android_re_mcp.handlers import static
from android_re_mcp.handlers.static import StaticHandler

FIXTURES = Path(__file__).parent / "fixtures"
APK = FIXTURES / "manifest_surface.apk"


@pytest.fixture(scope="module")
def parsed() -> dict:
    pytest.importorskip("androguard")
    result = StaticHandler().manifest_parse({"apk_path": str(APK), "include_surface": True})
    assert result["status"] == "ok", result
    return result["output"]


@pytest.fixture(scope="module")
def surface(parsed) -> dict:
    return parsed["surface"]


def _component(surface: dict, name: str) -> dict:
    return next(c for c in surface["components"] if c["name"] == name)


def test_the_default_output_has_no_surface():
    pytest.importorskip("androguard")
    result = StaticHandler().manifest_parse({"apk_path": str(APK)})
    assert result["status"] == "ok"
    assert "surface" not in result["output"]


def test_app_level_attributes(surface):
    assert surface["shared_user_id"] == "t.shared"
    assert surface["test_only"] is True
    assert surface["request_legacy_external_storage"] is True
    assert surface["profileable"] == {"shell": True, "enabled": True}


def test_custom_permissions_carry_level_and_group(surface):
    assert surface["permissions_defined"] == [
        {"name": "t.surf.SIG", "protection_level": "signature|privileged", "group": "t.surf.GROUP"},
        {"name": "t.surf.OPEN", "protection_level": "normal", "group": None},
    ]


def test_queries(surface):
    assert surface["queries"] == {
        "packages": ["com.example.bank"],
        "intents": [{"actions": ["android.intent.action.VIEW"], "categories": [], "data": [{"scheme": "https"}]}],
        "providers": ["com.example.auth"],
    }


def test_launch_mode_and_task_affinity(surface):
    main = _component(surface, "t.surf.Main")
    assert main["launch_mode"] == "singleTask"
    assert main["task_affinity"] == "t.other"
    assert "launch_mode" not in _component(surface, "t.surf.Plain")


def test_foreground_service_type_and_direct_boot(surface):
    sync = _component(surface, "t.surf.Sync")
    assert sync["foreground_service_type"] == ["dataSync", "location"]
    assert sync["direct_boot_aware"] is True
    assert _component(surface, "t.surf.Boot")["direct_boot_aware"] is True


def test_a_deep_link_host_from_a_string_resource_is_resolved(surface):
    verified = _component(surface, "t.surf.Main")["intent_filters"][1]
    assert verified["data"] == [{"scheme": "https", "host": "links.example.com", "pathPrefix": "/open"}]
    assert verified["auto_verify"] is True
    assert verified["browsable"] is True


def test_every_data_attribute_is_reported(surface):
    link = _component(surface, "t.surf.Link")["intent_filters"][0]
    assert link["data"] == [
        {"scheme": "myapp", "host": "callback", "port": "8443", "path": "/done"},
        {"pathPattern": "/item/.*", "pathAdvancedPattern": "/a/[0-9]+"},
        {"mimeType": "text/plain"},
    ]
    assert link["auto_verify"] is False


def test_deep_links_are_listed_once_per_filter_with_export_state(surface):
    assert surface["deep_links"] == [
        {"component": "t.surf.Main", "exported": True, "schemes": ["https"], "hosts": ["links.example.com"],
         "auto_verify": True},
        {"component": "t.surf.Link", "exported": True, "schemes": ["myapp"], "hosts": ["callback"],
         "auto_verify": False},
    ]
    launcher = _component(surface, "t.surf.Main")["intent_filters"][0]
    assert "deep_link" not in launcher, "MAIN/LAUNCHER is not a deep link"
    package = _component(surface, "t.surf.Boot")["intent_filters"][1]
    assert package["data"] == [{"scheme": "package"}]
    assert "deep_link" not in package, "a scheme without VIEW and BROWSABLE is not a deep link"


def _platform_values(attr: str) -> dict[int, str]:
    text = (FIXTURES / "platform_manifest_attrs.txt").read_text()
    block = text.split(f"attr/{attr} ")[1].split("resource 0x")[0]
    return {int(value, 16): name for name, value in re.findall(r"(\w+)\(0x[0-9a-f]+\)=(0x[0-9a-f]+)", block)}


def test_the_name_tables_match_the_platform():
    assert static._LAUNCH_MODES == _platform_values("launchMode")
    assert static._FOREGROUND_SERVICE_TYPES == _platform_values("foregroundServiceType")


def test_unknown_flag_bits_are_kept_as_hex():
    assert static._flag_names(0x9 | 0x100000, static._FOREGROUND_SERVICE_TYPES) == ["dataSync", "location", "0x100000"]
