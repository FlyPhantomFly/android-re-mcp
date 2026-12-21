"""apk_merge_splits: hermetic tests around the pinned APKEditor `m` wrapper.

The subprocess layer is faked (`ApkEditorHandler._run`), the jar is faked via
a patched tools_dir, and aapt2 is faked away — no jar, no Java, no Android
SDK needed. The one live test at the bottom is jar-gated (real merge of the
committed two-module fixture notesdemo_split.apks).
"""

from __future__ import annotations

import os
import shutil
import zipfile
from pathlib import Path

import pytest

from android_re_mcp.handlers.apkeditor import ApkEditorHandler


def _write_bundle(path: Path, *, marker: bool = False) -> None:
    """A two-module .apks: base (manifest+dex) + config split. With
    marker=True the base module carries APKEditor marker paths."""
    base_names = ["AndroidManifest.xml", "classes.dex", "resources.arsc"]
    if marker:
        base_names += ["classes.dex/\\.png", "AndroidManifest.xml/..xml"]
    with zipfile.ZipFile(path, "w") as outer:
        base = path.with_suffix(".base.tmp")
        with zipfile.ZipFile(base, "w") as b:
            for name in base_names:
                b.writestr(name, b"\x03\x00\x08\x00" + b"\0" * 16)
        split = path.with_suffix(".split.tmp")
        with zipfile.ZipFile(split, "w") as s:
            s.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\0" * 8)
            s.writestr("resources.arsc", b"\x02\x00\x0c\x00" + b"\0" * 8)
        outer.write(base, "base.apk")
        outer.write(split, "split_en.apk")
        base.unlink()
        split.unlink()


def _run_writes_output(self, java, jar_path, argv, timeout):
    """A _run fake that records nothing special and writes a minimal merged
    APK at the -o path, like the real jar would."""
    output = Path(argv[argv.index("-o") + 1])
    with zipfile.ZipFile(output, "w") as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\0" * 16)
        z.writestr("classes.dex", b"dex\n" + b"\0" * 16)
        z.writestr("resources.arsc", b"\x02\x00\x0c\x00" + b"\0" * 16)
        z.writestr("lib/arm64-v8a/libnotes.so", b"\x7fELF" + b"\0" * 8)
    return type("P", (), {"returncode": 0, "stdout": "[MERGE] Saved", "stderr": ""})


@pytest.fixture
def jar(tmp_path, monkeypatch):
    """A fake apkeditor.jar + java, without touching the real tools dir."""
    fake = tmp_path / "apkeditor.jar"
    fake.write_bytes(b"PK fake jar")
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(tmp_path))
    monkeypatch.delenv("ANDROID_RE_MCP_CONFIG", raising=False)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/java" if name == "java" else None)
    return fake


@pytest.fixture
def inputs(tmp_path):
    bundle = tmp_path / "bundle.apks"
    _write_bundle(bundle)
    return {"bundle": bundle, "tmp": tmp_path}


# ── honest refusals before the jar runs ───────────────────────────────────


def test_missing_jar_is_missing_tool(tmp_path, monkeypatch, inputs):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(tmp_path))
    monkeypatch.delenv("ANDROID_RE_MCP_CONFIG", raising=False)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/java" if name == "java" else None)
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(inputs["bundle"]), "output_apk": str(inputs["tmp"] / "m.apk")})
    assert out["status"] == "missing_tool"
    assert "install_tool" in out["error"]


def test_missing_java_is_missing_tool(jar, inputs, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(inputs["bundle"]), "output_apk": str(inputs["tmp"] / "m.apk")})
    assert out["status"] == "missing_tool"


def test_output_must_not_exist(jar, inputs):
    existing = inputs["tmp"] / "exists.apk"
    existing.write_bytes(b"PK\x05\x06" + b"\0" * 18)
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(inputs["bundle"]), "output_apk": str(existing)})
    assert out["status"] == "error"
    assert "already exists" in out["error"]


def test_missing_input_is_an_honest_error(jar, inputs):
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(inputs["tmp"] / "nope.apks"),
         "output_apk": str(inputs["tmp"] / "m.apk")})
    assert out["status"] == "error"
    assert "does not exist" in out["error"]


def test_non_zip_input_is_an_honest_error(jar, inputs):
    plain = inputs["tmp"] / "plain.apks"
    plain.write_bytes(b"definitely not a zip")
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(plain), "output_apk": str(inputs["tmp"] / "m.apk")})
    assert out["status"] == "error"
    assert "not a readable zip" in out["error"]


def test_zip_without_apk_members_is_not_a_bundle(jar, inputs):
    plain = inputs["tmp"] / "plainzip.apks"
    with zipfile.ZipFile(plain, "w") as z:
        z.writestr("readme.txt", b"no apk here")
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(plain), "output_apk": str(inputs["tmp"] / "m.apk")})
    assert out["status"] == "error"
    assert "not_a_bundle" in out["error"]


def test_marker_protected_input_is_refused_before_the_jar(jar, tmp_path, monkeypatch):
    protected = tmp_path / "protected.apks"
    _write_bundle(protected, marker=True)
    called = []
    monkeypatch.setattr(ApkEditorHandler, "_run", lambda *a, **k: called.append(a))
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(protected), "output_apk": str(tmp_path / "m.apk")})
    assert out["status"] == "error"
    assert out["error"].startswith("protected_input")
    assert "classes.dex/" in out["output"]["marker_paths"][0]
    assert called == [], "the jar must never run on a marker-protected bundle"


def test_expected_sha256_mismatch_is_refused(jar, inputs):
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(inputs["bundle"]), "output_apk": str(inputs["tmp"] / "m.apk"),
         "expected_sha256": "0" * 64})
    assert out["status"] == "error"
    assert "expected_sha256 mismatch" in out["error"]


def test_expected_sha256_on_a_directory_is_refused_not_ignored(jar, tmp_path):
    modules = tmp_path / "modules"
    modules.mkdir()
    _write_bundle(modules / "base.apks")
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(modules), "output_apk": str(tmp_path / "m.apk"),
         "expected_sha256": "0" * 64})
    assert out["status"] == "error"
    assert "applies to a bundle file" in out["error"]


def test_nonzero_jar_exit_is_an_error_even_when_an_output_exists(jar, inputs, monkeypatch):
    def fake_run(self, java, jar_path, argv, timeout):
        output = Path(argv[argv.index("-o") + 1])
        with zipfile.ZipFile(output, "w") as z:
            z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\0" * 8)
        return type("P", (), {"returncode": 1, "stdout": "", "stderr": "ERROR: merge failed"})

    monkeypatch.setattr(ApkEditorHandler, "_run", fake_run)
    out_path = inputs["tmp"] / "merged.apk"
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(inputs["bundle"]), "output_apk": str(out_path)})
    assert out["status"] == "error", out
    assert out["output"]["exit_code"] == 1
    assert not out_path.exists(), "a failed merge must not leave a partial output"


def test_unreadable_output_is_an_error_and_removed(jar, inputs, monkeypatch):
    def fake_run(self, java, jar_path, argv, timeout):
        Path(argv[argv.index("-o") + 1]).write_bytes(b"not a zip")
        return type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})

    monkeypatch.setattr(ApkEditorHandler, "_run", fake_run)
    out_path = inputs["tmp"] / "merged.apk"
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(inputs["bundle"]), "output_apk": str(out_path)})
    assert out["status"] == "error", out
    assert "not a readable zip" in out["error"]
    assert not out_path.exists()


def test_a_member_larger_than_the_old_64_mib_cap_preflights(jar, tmp_path, monkeypatch):
    """The old read(64 MiB) truncated larger members and blamed the bundle."""
    bundle = tmp_path / "big.apks"
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as outer:
        base = tmp_path / "big-base.apk"
        with zipfile.ZipFile(base, "w", zipfile.ZIP_DEFLATED) as b:
            b.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\0" * 8)
            b.writestr("classes.dex", b"dex\n035\0" + b"\0" * (65 * 1024 * 1024))
        outer.write(base, "base.apk")
        base.unlink()
    monkeypatch.setattr(ApkEditorHandler, "_run",
                        lambda self, java, jar_path, argv, timeout: _run_writes_output(
                            self, java, jar_path, argv, timeout))
    import android_re_mcp.handlers.apkops as apkops_mod
    monkeypatch.setattr(apkops_mod.ApkOpsHandler, "_find_aapt2", staticmethod(lambda: None))
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(bundle), "output_apk": str(tmp_path / "merged.apk")})
    assert out["status"] == "ok", out
    assert out["output"]["splits"][0]["dex_count"] == 1


# ── argv contract + happy path with a faked _run ──────────────────────────


def test_argv_contract_and_happy_path(jar, inputs, monkeypatch):
    import android_re_mcp.handlers.apkops as apkops_mod

    monkeypatch.setattr(apkops_mod.ApkOpsHandler, "_find_aapt2", staticmethod(lambda: None))
    seen = {}

    def fake_run(self, java, jar_path, argv, timeout):
        seen["argv"] = list(argv)
        seen["timeout"] = timeout
        return _run_writes_output(self, java, jar_path, argv, timeout)

    monkeypatch.setattr(ApkEditorHandler, "_run", fake_run)
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(inputs["bundle"]), "output_apk": str(inputs["tmp"] / "merged.apk"),
         "extract_native_libs": "true", "validate_resources_dir": True,
         "validate_modules": False})
    assert out["status"] == "ok", out
    argv = seen["argv"]
    assert argv[0] == "m"
    assert "-clean-meta" in argv, "always stripped of stale signature blocks"
    i = argv.index("-extractNativeLibs")
    assert argv[i:i + 2] == ["-extractNativeLibs", "true"]
    assert "-validate-modules" not in argv, "validate_modules=False must not pass the flag"
    assert "-vrd" in argv
    assert seen["timeout"] == 900
    o = out["output"]
    assert o["input_kind"] == "bundle"
    assert o["split_count"] == 2
    assert o["merged"]["dex"] == ["classes.dex"]
    assert o["merged"]["native_lib_abis"] == ["arm64-v8a"]
    assert o["merged"]["has_signature_block"] is False
    assert "stripped (unsigned)" in o["signature"]
    assert o["verification"]["aapt2"] == "unavailable"
    assert "aapt2 not found" in o["warnings"][0]
    assert o["next"] == "apk_sign"


def test_defaults_pass_validate_modules(jar, inputs, monkeypatch):
    import android_re_mcp.handlers.apkops as apkops_mod

    monkeypatch.setattr(apkops_mod.ApkOpsHandler, "_find_aapt2", staticmethod(lambda: None))
    seen = {}

    def fake_run(self, java, jar_path, argv, timeout):
        seen["argv"] = list(argv)
        return _run_writes_output(self, java, jar_path, argv, timeout)

    monkeypatch.setattr(ApkEditorHandler, "_run", fake_run)
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(inputs["bundle"]), "output_apk": str(inputs["tmp"] / "merged.apk")})
    assert out["status"] == "ok", out
    argv = seen["argv"]
    assert "-validate-modules" in argv, "validate_modules defaults to true"
    assert "-extractNativeLibs" in argv and "manifest" in argv
    assert "-vrd" not in argv, "validate_resources_dir defaults to false"


# ── failure mapping ───────────────────────────────────────────────────────


def test_exit_zero_without_output_is_a_failure(jar, inputs, monkeypatch):
    """APKEditor's protected/empty-module path exits 0 with no output — the
    pre-flight catches markers, but a silent no-output must still fail."""
    monkeypatch.setattr(
        ApkEditorHandler, "_run",
        lambda self, j, jp, argv, t: type("P", (), {"returncode": 0, "stdout": "", "stderr": ""}))
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(inputs["bundle"]), "output_apk": str(inputs["tmp"] / "m.apk")})
    assert out["status"] == "error"
    assert "exited 0 without writing" in out["error"]


def test_not_a_bundle_from_the_jar_log(jar, inputs, monkeypatch):
    monkeypatch.setattr(
        ApkEditorHandler, "_run",
        lambda self, j, jp, argv, t: type("P", (), {"returncode": 1,
                                                   "stdout": "No *.apk files found on: x",
                                                   "stderr": ""}))
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(inputs["bundle"]), "output_apk": str(inputs["tmp"] / "m.apk")})
    assert out["status"] == "error"
    assert "not_a_bundle" in out["error"]


def test_timeout_is_honest(jar, inputs, monkeypatch):
    import subprocess

    def timeout_run(self, java, jar_path, argv, timeout):
        raise subprocess.TimeoutExpired(cmd="java", timeout=timeout)

    monkeypatch.setattr(ApkEditorHandler, "_run", timeout_run)
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(inputs["bundle"]), "output_apk": str(inputs["tmp"] / "m.apk")})
    assert out["status"] == "error"
    assert "timeout" in out["error"]
    assert out["output"]["timeout"] is True


def test_temp_dir_is_cleaned_up_on_failure(jar, inputs, monkeypatch):
    import android_re_mcp.handlers.apkeditor as mod

    monkeypatch.setattr(
        ApkEditorHandler, "_run",
        lambda self, j, jp, argv, t: type("P", (), {"returncode": 1, "stdout": "boom", "stderr": ""}))
    scratch = mod.scratch_dir("apkeditor")
    before = sorted(p.name for p in scratch.iterdir()) if scratch.exists() else []
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(inputs["bundle"]), "output_apk": str(inputs["tmp"] / "m.apk")})
    assert out["status"] == "error"
    after = sorted(p.name for p in scratch.iterdir()) if scratch.exists() else []
    assert before == after, "no temp litter survives a failed merge"


def test_aapt2_badging_parses(jar, inputs, monkeypatch):
    import android_re_mcp.handlers.apkeditor as mod
    import android_re_mcp.handlers.apkops as apkops_mod

    monkeypatch.setattr(ApkEditorHandler, "_run", _run_writes_output)
    monkeypatch.setattr(apkops_mod.ApkOpsHandler, "_find_aapt2",
                        staticmethod(lambda: "/fake/aapt2"))

    def fake_aapt2(cmd, **kwargs):
        return type("P", (), {"returncode": 0,
                              "stdout": ("package: name='com.example.notes' "
                                         "versionCode='23' versionName='2.3.1 beta 4'"),
                              "stderr": ""})

    monkeypatch.setattr(mod.subprocess, "run", fake_aapt2)
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(inputs["bundle"]), "output_apk": str(inputs["tmp"] / "m.apk")})
    assert out["status"] == "ok", out
    assert out["output"]["manifest"] == {"package": "com.example.notes",
                                         "version_code": "23", "version_name": "2.3.1 beta 4"}
    assert out["output"]["verification"] == {"aapt2": "ok"}


def test_aapt2_reject_but_zip_readable_is_a_warning(jar, inputs, monkeypatch):
    import android_re_mcp.handlers.apkeditor as mod
    import android_re_mcp.handlers.apkops as apkops_mod

    monkeypatch.setattr(ApkEditorHandler, "_run", _run_writes_output)
    monkeypatch.setattr(apkops_mod.ApkOpsHandler, "_find_aapt2",
                        staticmethod(lambda: "/fake/aapt2"))

    def failing_aapt2(cmd, **kwargs):
        return type("P", (), {"returncode": 1, "stdout": "", "stderr": "badging failed"})

    monkeypatch.setattr(mod.subprocess, "run", failing_aapt2)
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(inputs["bundle"]), "output_apk": str(inputs["tmp"] / "m.apk")})
    assert out["status"] == "ok", out
    assert out["output"]["verification"] == {"aapt2": "failed"}
    assert any("badging failed" in w for w in out["output"]["warnings"])


# ── the live jar-gated merge (real jar, committed fixture) ────────────────

from jar_gate import jar_gated

REAL_TOOLS_DIR = os.environ.get("ANDROID_RE_MCP_TOOLS_DIR") or str(Path.home() / "tools")
APKEDITOR_JAR_AVAILABLE = ((Path(REAL_TOOLS_DIR) / "apkeditor.jar").is_file()
                           and shutil.which("java") is not None)
LIVE_MERGE = jar_gated(APKEDITOR_JAR_AVAILABLE, "apkeditor.jar / java not available")


@pytest.fixture
def real_tools(monkeypatch):
    """Jar-gated tests run against the real ~/tools (the autouse fixture repoints HOME)."""
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", REAL_TOOLS_DIR)


@LIVE_MERGE
def test_live_merge_of_the_committed_bundle(tmp_path, real_tools):
    bundle = Path(__file__).parent / "fixtures" / "notesdemo_split.apks"
    out = ApkEditorHandler().apk_merge_splits(
        {"input_path": str(bundle), "output_apk": str(tmp_path / "merged.apk")})
    assert out["status"] == "ok", out
    o = out["output"]
    assert o["split_count"] == 2
    assert o["merged"]["dex"] == ["classes.dex"]
    assert o["merged"]["has_signature_block"] is False
    if o["verification"]["aapt2"] == "ok":
        assert o["manifest"]["package"] == "com.example.notes"
        assert o["manifest"]["version_code"] == "23"
    else:
        # aapt2 may be absent in CI, but then the verification must say so
        # honestly instead of silently skipping the check
        assert o["verification"]["aapt2"] in ("unavailable", "failed"), o["verification"]


def test_module_stats_ignores_directory_entries(tmp_path):
    """A `lib/` directory entry produced a phantom '' ABI in the inventory
    (abis: ['', 'arm64-v8a'])."""
    from android_re_mcp.handlers.apkeditor import ApkEditorHandler

    h = ApkEditorHandler()
    stats = h._module_stats_from_names(
        ["lib/", "lib/arm64-v8a/libx.so", "AndroidManifest.xml"])
    assert stats["abis"] == ["arm64-v8a"], stats

    # the merged-output inventory has the same shape
    out = tmp_path / "merged.apk"
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("lib/", b"")
        z.writestr("lib/arm64-v8a/libx.so", b"\x7fELF")
        z.writestr("classes.dex", b"dex")
    inv = h._inventory_output(out)
    assert inv["native_lib_abis"] == ["arm64-v8a"], inv
