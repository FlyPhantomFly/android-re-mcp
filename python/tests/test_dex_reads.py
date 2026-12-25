"""dex_disassemble, dex_xrefs, dex_strings, whole-APK dex_patch, and the scans that replace androguard.

The version gate and the result shaping run without a jar; the rest runs the pinned one.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import zipfile

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers import dex as dex_mod
from android_re_mcp.handlers import static as static_mod
from android_re_mcp.handlers.dex import DexHandler, jar_version
from android_re_mcp.handlers.jni import collect_declarations
from android_re_mcp.paths import tools_dir as _tools_dir_fn
from jar_gate import jar_gated

_REAL_TOOLS_DIR = _tools_dir_fn()  # captured before the isolated HOME fixture
_HAS_0_8 = jar_version(_REAL_TOOLS_DIR / "dexfile-cli.jar") >= dex_mod.WHOLE_APK and shutil.which("java")
needs_0_8 = jar_gated(_HAS_0_8, "needs a dexfile-cli build of 0.8.0 or newer")

API = """.class public Lp/Api;
.super Ljava/lang/Object;
.field public static final URL:Ljava/lang/String; = "https://a.example/key"
.method public static ok()Z
    .registers 1
    const/4 v0, 0x0
    return v0
.end method
.method public static native raw([B)I
.end method
"""
USER = """.class public Lp/User;
.super Ljava/lang/Object;
.method public static run([B)V
    .registers 4
    invoke-static {}, Lp/Api;->ok()Z
    const-string v0, "AES"
    invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
    new-instance v1, Ljavax/crypto/spec/SecretKeySpec;
    invoke-direct {v1, p0, v0}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
    return-void
.end method
"""


def _jar(directory, version=None):
    directory.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(directory / "dexfile-cli.jar", "w") as z:
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        if version:
            z.writestr(dex_mod._VERSION_FILE, f"version={version}\ndexfile=v1.8.0\n")
    return directory


@pytest.fixture
def jar(tmp_path, monkeypatch):
    """Install a stand-in jar of a version and record what would run."""
    calls = []

    def install(version, answer=None):
        monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(_jar(tmp_path / "tools", version)))
        monkeypatch.setattr(dex_mod, "find_cli", lambda name: "/usr/bin/java")
        monkeypatch.setattr(DexHandler, "_detect_utf8_locale", lambda self: "C.UTF-8")

        def run(argv, **kwargs):
            calls.append(argv[3:])
            return subprocess.CompletedProcess(argv, 0, json.dumps(answer or {}), "")
        monkeypatch.setattr(dex_mod.subprocess, "run", run)
        return calls
    return install


@pytest.fixture
def dex_file(tmp_path):
    path = tmp_path / "a.dex"
    path.write_bytes(b"dex\n035\0")
    return str(path)


@pytest.mark.parametrize("version, expected", [("0.6.3", (0, 6, 3)), ("0.8.0-dev", (0, 8, 0)), (None, (0,))])
def test_jar_version_comes_from_the_jar(tmp_path, version, expected):
    assert jar_version(_jar(tmp_path, version) / "dexfile-cli.jar") == expected
    assert jar_version(tmp_path / "absent.jar") == ()


@pytest.mark.parametrize("tool, args", [
    ("dex_disassemble", {"class_name": "p.A"}), ("dex_xrefs", {"class_name": "p.A"}), ("dex_strings", {}),
    ("dex_patch", {"dry_run": True, "ops": [{"op": "replace-const-string", "old": "a", "new": "b"}]}),
    ("dex_patch", {"ops": [{"op": "return-constant", "class": "p.A", "method": "m", "value": True}]}),
])
def test_an_old_jar_is_named_and_not_run(jar, dex_file, tmp_path, tool, args):
    calls = jar(None)
    result = getattr(DexHandler(), tool)({"dex_path": dex_file, **args})
    assert result["status"] == "missing_tool"
    assert "0.8.0" in result["error"] and "0.6.2 or older" in result["error"]
    assert calls == []
    assert not (tmp_path / "a.dex.bak").exists()


@pytest.mark.parametrize("renames", [[("p.A", "p.B"), ("p.B", "p.A")], [("p.A", "p.A")], [("p.A", "p.B"), ("p.B", "p.C")]])
def test_class_renames_an_old_jar_gets_wrong_are_refused(jar, dex_file, renames):
    ops = [{"op": "rename", "target": "class", "class": a, "new_name": b} for a, b in renames]
    calls = jar(None)
    result = DexHandler().dex_patch({"dex_path": dex_file, "ops": ops})
    assert result["status"] == "error" and "0.6.3" in result["error"]
    assert calls == []
    jar("0.6.3", {"ops": [{"op": "rename", "matched": 1}]})
    assert DexHandler().dex_patch({"dex_path": dex_file, "ops": ops})["status"] == "ok"


def test_one_class_rename_on_an_old_jar_carries_a_warning(jar, dex_file):
    ops = [{"op": "rename", "target": "class", "class": "p.A", "new_name": "p.B"}]
    answer = {"ops": [{"op": "rename", "matched": 1}]}
    jar(None, answer)
    assert "0.6.3" in DexHandler().dex_patch({"dex_path": dex_file, "ops": ops})["result"]["warning"]
    jar("0.6.3", answer)
    assert "warning" not in DexHandler().dex_patch({"dex_path": dex_file, "ops": ops})["result"]


def test_new_broken_references_are_a_warning(jar, dex_file):
    jar("0.8.0", {"ops": [{"op": "delete-class", "matched": 1}], "new_unresolved_references": {"before": 0, "after": 2}})
    result = DexHandler().dex_patch({"dex_path": dex_file, "ops": [{"op": "delete-class", "class": "p.A"}]})
    assert result["status"] == "warning"
    assert "new_unresolved_references" in result["result"]["next_step"]


# what dexfile-cli 0.8.3 prints when p.B still calls p.A.m() after p.A is deleted
_DELETED = {"classes": ["p.A"], "members": 1, "sample": ["Lp/A;->m()V"],
            "message": "the patched dex still refers to classes the ops deleted — they fail at run time unless "
                       "that code is never reached"}
# and with a call also retargeted to p.E, which has no n()
_UNRESOLVED = {"before": 0, "after": 1, "new": 1, "sample": ["Lp/E;->n()V"],
               "message": "the patched dex refers to members its own classes no longer have — check the ops before "
                          "using it"}


def test_references_to_deleted_classes_are_a_warning(jar, dex_file):
    delete = {"op": "delete-class", "class": "p.A"}
    jar("0.8.3", {"ops": [{"op": "delete-class", "matched": 1}], "references_to_deleted_classes": _DELETED})
    result = DexHandler().dex_patch({"dex_path": dex_file, "ops": [delete]})
    assert result["status"] == "warning"
    assert "references_to_deleted_classes" in result["result"]["next_step"]
    assert result["result"]["references_to_deleted_classes"] == _DELETED
    # with both reports the next step names both
    retarget = {"op": "retarget-invoke", "class": "p.D", "name": "n", "to_class": "p.E"}
    jar("0.8.3", {"ops": [{"op": "delete-class", "matched": 1}, {"op": "retarget-invoke", "matched": 1}],
                  "new_unresolved_references": _UNRESOLVED, "references_to_deleted_classes": _DELETED})
    result = DexHandler().dex_patch({"dex_path": dex_file, "ops": [delete, retarget]})
    assert result["status"] == "warning"
    assert all(key in result["result"]["next_step"]
               for key in ("new_unresolved_references", "references_to_deleted_classes"))



# what dexfile-cli 0.8.4 prints for ops that rename p.A to p.B and add p.C whose smali still calls p.A.m()
_RENAMED = {"severity": "warning", "classes": [{"referenced": "p.A", "renamed_to": "p.B"}],
            "message": "smali text this patch added still names a class the same ops file renamed, and the output "
                       "does not define that name — the inserted code is not rewritten by the rename, so it fails at "
                       "run time unless it is never reached; write the new name in the smali"}


def test_references_to_renamed_classes_are_a_warning(jar, dex_file):
    ops = [{"op": "rename", "target": "class", "class": "p.A", "new_name": "p.B"},
           {"op": "add-class", "smali": ".class public Lp/C;\n.super Ljava/lang/Object;\n"}]
    jar("0.8.4", {"ops": [{"op": "rename", "matched": 1}, {"op": "add-class", "matched": 1}],
                  "references_to_renamed_classes": _RENAMED})
    result = DexHandler().dex_patch({"dex_path": dex_file, "ops": ops})
    assert result["status"] == "warning"
    assert "references_to_renamed_classes" in result["result"]["next_step"]
    assert result["result"]["references_to_renamed_classes"] == _RENAMED

def test_a_dry_run_leaves_no_backup(jar, dex_file, tmp_path):
    calls = jar("0.8.0", {"ops": [{"op": "delete-class", "matched": 1}]})
    out = DexHandler().dex_patch({"dex_path": dex_file, "dry_run": True, "ops": [{"op": "delete-class", "class": "p.A"}]})
    assert "nothing was written" in out["result"]["next_step"]
    assert "--dry-run" in calls[0]
    assert not (tmp_path / "a.dex.bak").exists()


def test_values_that_look_like_flags_stay_values(jar, dex_file):
    calls = jar("0.8.0", {"refs": [], "strings": []})
    DexHandler().dex_xrefs({"dex_path": dex_file, "string": "--out=x"})
    DexHandler().dex_strings({"dex_path": dex_file, "pattern": "-k"})
    assert "--string=--out=x" in calls[0] and "--regex=-k" in calls[1]


def test_disassembly_is_paged(jar, dex_file):
    jar("0.8.0", {"class": "p.A", "smali": "\n".join(f"l{i}" for i in range(10)), "lines": 10})
    out = DexHandler().dex_disassemble({"dex_path": dex_file, "class_name": "p.A", "offset_lines": 4, "max_lines": 3})
    out = out["result"]
    assert out["smali"] == "l4\nl5\nl6"
    assert out["total_lines"] == 10 and out["truncated"] is True and "offset_lines=7" in out["hint"]


def test_the_limit_respects_the_server_cap_and_the_total_is_kept(jar, dex_file, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_OUTPUT_LINES", "2")
    calls = jar("0.8.0", {"total": 9, "shown": 2, "truncated": True, "refs": [{}, {}]})
    out = DexHandler().dex_xrefs({"dex_path": dex_file, "class_name": "p.A", "limit": 50})["result"]
    assert calls[0][calls[0].index("--limit") + 1] == "2"
    assert out["total"] == 9 and out["hint"].startswith("7 more omitted.")


@pytest.mark.parametrize("args", [
    {}, {"class_name": "p.A", "string": "x"}, {"string": "x", "method": "m"},
    {"class_name": "p.A", "method": "m", "field": "f"}, {"class_name": "p.A", "descriptor": "()V"},
])
def test_unclear_xref_queries_are_refused(jar, dex_file, args):
    calls = jar("0.8.0")
    assert DexHandler().dex_xrefs({"dex_path": dex_file, **args})["status"] == "error"
    assert calls == []


def test_exactly_one_input_is_required(jar, dex_file):
    calls = jar("0.8.0")
    h = DexHandler()
    ops = [{"op": "delete-class", "class": "p.A"}]
    for args in ({}, {"dex_path": dex_file, "apk_path": dex_file}):
        assert h.dex_strings(args)["status"] == "error"
        assert h.dex_patch({**args, "ops": ops})["status"] == "error"
    assert calls == []


def test_class_names_are_checked_by_the_guard():
    for tool in ("dex_disassemble", "dex_xrefs"):
        with pytest.raises(guard.GuardError):
            guard.validate(tool, {"class_name": "../x"})


@pytest.mark.parametrize("names", [["classes.dex", "classes-x.dex"], ["classes1.dex"], []])
def test_an_apk_the_jar_reads_differently_goes_to_androguard(jar, tmp_path, names):
    calls = jar("0.8.0", {"methods": []})
    apk = tmp_path / "x.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("a.txt", "x")
        for name in names:
            z.writestr(name, b"dex")
    assert DexHandler().native_methods(str(apk)) is None
    assert calls == []


# ── with a real 0.8.0 build ───────────────────────────────────────────────

@pytest.fixture
def real_apk(monkeypatch, tmp_path):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(_REAL_TOOLS_DIR))
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as z:
        for name, smali in (("classes2.dex", USER), ("classes.dex", API)):
            out = tmp_path / f"part-{name}"
            assert DexHandler().dex_assemble({"smali_text": smali, "output_path": str(out)})["status"] == "ok"
            z.write(out, name)
    return str(apk)


@needs_0_8
def test_real_reads_cover_every_dex(real_apk):
    h = DexHandler()
    ref = h.dex_xrefs({"apk_path": real_apk, "class_name": "p.Api", "method": "ok"})["result"]["refs"][0]
    assert (ref["dex"], ref["class"], ref["method"]) == ("classes2.dex", "p.User", "run([B)V")
    used = h.dex_strings({"apk_path": real_apk, "pattern": "^https", "usage": True})["result"]["strings"]
    assert used[0]["used_by"] == ["classes.dex: p.Api->URL (static value)"]
    smali = h.dex_disassemble({"apk_path": real_apk, "class_name": "p.Api", "method": "ok"})["result"]["smali"]
    assert smali.startswith(".method public static ok()Z")
    assert h.dex_read_class_outline({"apk_path": real_apk, "class_name": "p.User"})["result"]["dex"] == "classes2.dex"
    assert h.dex_validate({"apk_path": real_apk})["result"]["ok"] is True


@needs_0_8
def test_real_apk_patch_then_swap(real_apk, tmp_path):
    h = DexHandler()
    ops = [{"op": "return-constant", "class": "p.Api", "method": "ok", "value": True},
           {"op": "rename", "target": "method", "class": "p.Api", "name": "ok", "new_name": "yes"}]
    out = h.dex_patch({"apk_path": real_apk, "output_dir": str(tmp_path / "out"), "ops": ops})
    assert out["status"] == "ok", out
    new_apk = str(tmp_path / "new.apk")
    source = real_apk
    for changed in out["result"]["changed"]:
        swapped = h.dex_swap({"apk_path": source, "dex_path": changed["path"], "entry_name": changed["dex"],
                              "output_apk": new_apk})
        assert swapped["status"] == "ok", swapped
        source = new_apk
    assert h.dex_xrefs({"apk_path": new_apk, "class_name": "p.Api", "method": "yes"})["result"]["total"] == 1
    assert h.dex_validate({"apk_path": new_apk})["result"]["ok"] is True


@needs_0_8
def test_the_jar_and_androguard_give_the_same_answers(real_apk, monkeypatch):
    pytest.importorskip("androguard")
    handler = static_mod.StaticHandler()

    def answers():
        crypto = handler.find_crypto_usage({"apk_path": real_apk})["output"]
        code = handler.analyze_code({"apk_path": real_apk, "class_filter": "p."})["output"]["methods"]
        return (sorted(map(str, crypto["usages"])), crypto["summary"], collect_declarations(real_apk),
                sorted((m["class"], m["method"], sorted(m["callers"]), sorted(m["callees"])) for m in code))

    with monkeypatch.context() as patch:
        patch.setattr(static_mod, "_analyze_apk", lambda path: pytest.fail("androguard was used"))
        from_jar = answers()
    monkeypatch.setattr(DexHandler, "scan_apk", lambda *args: None)
    assert from_jar == answers()
    assert from_jar[1] == {"Cipher": 1, "SecretKeySpec": 1}
