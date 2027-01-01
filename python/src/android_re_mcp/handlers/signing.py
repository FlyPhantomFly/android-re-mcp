"""
handlers/signing.py — APK signing via uber-apk-signer.

Tools: apk_sign, apk_rebuild_sign
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from android_re_mcp.clitools import find_cli, jvm_text
from android_re_mcp.config import config_problem, load_config, signer_jar
from android_re_mcp.handlers.apkscan import clear_encryption_flags
from android_re_mcp.paths import artifact_key, data_dir, scratch_dir

logger = logging.getLogger(__name__)

_TIMEOUT = 120


def _load_config() -> dict:
    """[signing] settings; jar_path is always an absolute path."""
    cfg = dict(load_config().get("signing", {}))
    cfg["jar_path"] = str(signer_jar())
    return cfg


def signing_config_error() -> dict | None:
    """An error result when the user's config.toml exists but could not be loaded, else ``None``.

    The file may hold the ``[signing]`` keystore, and without it the signer
    quietly falls back to its debug key: an APK the user believes is release
    signed would come out debug signed (pass-2 F-33). Refuse instead.
    """
    problem = config_problem()
    if problem is None:
        return None
    return {
        "status": "error",
        "tool": "uber-apk-signer",
        "error": (f"{problem}. Refusing to sign: that file may hold your [signing] keystore settings, "
                  "and without them the APK would be signed with the debug key."),
        "hint": ("Fix the file (`python -c \"import tomllib,sys; tomllib.load(open(sys.argv[1],'rb'))\" <file>` "
                 "prints the line that fails), or move it aside to sign with the debug key on purpose."),
    }


def _zipalign_candidates() -> list[str]:
    """zipalign on PATH, then each SDK build-tools/<ver>/zipalign, newest version first."""
    found = [z] if (z := find_cli("zipalign")) else []
    for root in (os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT"),
                 str(Path.home() / "Android" / "Sdk")):
        if not root:
            continue
        tools = Path(root).glob("build-tools/*/zipalign")

        def version(p: Path) -> tuple:
            return tuple(int(x) if x.isdigit() else 0 for x in p.parent.name.replace("-", ".").split("."))

        found += [str(p) for p in sorted(tools, key=version, reverse=True) if str(p) not in found]
    return found


def zipalign_16k() -> str | None:
    """A zipalign that knows -P (build-tools 35.0.0 and newer; 34.0.0 does not), or None.

    Its usage text is a literal in the binary, so the file is read, never run (check_tools' read-only mode
    calls this).
    """
    for zipalign in _zipalign_candidates():
        try:
            path = Path(zipalign)
            if path.stat().st_size > 64 * 1024 * 1024:
                continue
            if b"-P <pagesize_kb>" in path.read_bytes():
                return zipalign
        except OSError:
            continue
    return None


def align_apk(src: Path, dst: Path) -> str:
    """Align *src* into *dst* for 16 KB pages before signing (GAP-23): uber-apk-signer's own zipalign pass uses
    -p, which puts stored libraries on 4 KB boundaries, so the signer runs with --skipZipAlign after this.
    Returns how it was aligned."""
    zipalign = zipalign_16k()
    if zipalign:
        proc = subprocess.run([zipalign, "-P", "16", "-f", "4", str(src), str(dst)], capture_output=True,
                              text=True, errors="replace", timeout=_TIMEOUT, stdin=subprocess.DEVNULL)
        if proc.returncode == 0 and dst.is_file():
            return f"zipalign -P 16 ({zipalign})"
    from android_re_mcp.handlers.apkscan import align_zip_16k
    align_zip_16k(str(src), str(dst))
    return "python (no zipalign with -P found)"


def _keep_aligned_name(signed: Path, idsig: Path, stem: str) -> tuple[Path, Path]:
    """With --skipZipAlign uber-apk-signer names its output '<stem>-debugSigned.apk' instead of
    '<stem>-aligned-debugSigned.apk'; the file is aligned (align_apk did it), so it keeps the name callers
    have always been given. The v4 sidecar follows."""
    prefix = stem + "-"
    if not signed.name.startswith(prefix) or signed.name.startswith(prefix + "aligned-"):
        return signed, idsig
    renamed = signed.with_name(prefix + "aligned-" + signed.name[len(prefix):])
    signed.replace(renamed)
    if idsig.is_file():
        new_idsig = renamed.with_name(renamed.name + ".idsig")
        idsig.replace(new_idsig)
        idsig = new_idsig
    else:
        idsig = renamed.with_name(renamed.name + ".idsig")
    return renamed, idsig


def sign_command(apk_path: str, out_dir: str | None = None, allow_resign: bool = False,
                 skip_zipalign: bool = False) -> list[str]:
    """The uber-apk-signer argv, with the configured keystore (R7-9a).

    Shared by apk_sign and inject_gadget — 1.10.0's inject_gadget built
    its own command and silently ignored the configured keystore.
    """
    cfg = _load_config()
    cmd = [find_cli("java") or "java", "-jar", cfg.get("jar_path", "uber-apk-signer.jar"), "--apks", apk_path]
    if out_dir:
        cmd += ["--out", out_dir]
    if skip_zipalign:
        cmd.append("--skipZipAlign")  # align_apk already put stored libraries on 16 KB boundaries
    if allow_resign:
        # uber-apk-signer skips an APK that is already signed ("already signed SKIP", exit 2); the untouched
        # splits of a pulled app all are, and a set must end up under one signer (GAP-24)
        cmd.append("--allowResign")
    ks = cfg.get("keystore_path", "")
    if ks:
        cmd += [
            "--ks", ks,
            "--ksPass", cfg.get("keystore_password", ""),
            "--ksAlias", cfg.get("key_alias", ""),
            "--ksKeyPass", cfg.get("key_password", ""),
        ]
    return cmd


def snapshot_dir(d: Path) -> dict[str, tuple[int, int]]:
    """(mtime_ns, size) of every file in *d* — the fresh-output baseline."""
    return {c.name: (c.stat().st_mtime_ns, c.stat().st_size)
            for c in d.iterdir() if c.is_file()}

def signer_output_candidates(out_dir: Path, unsigned: Path) -> list[Path]:
    """Files in *out_dir* that look like the signer's output for *unsigned*.

    uber-apk-signer names its debug-keystore output
    '<unsigned-stem>-aligned-debugSigned.apk' (capital S; a lowercase glob
    never matched it) and writes an apksigner v4 sidecar '<that>.apk.idsig'
    next to it. The unsigned input itself is never a candidate, even when
    its own name contains 'signed'.
    """
    return [c for c in out_dir.iterdir()
            if c.is_file() and c.name != unsigned.name
            and c.name.lower().startswith(unsigned.stem.lower())
            and "signed" in c.name.lower() and c.name.lower().endswith(".apk")]


def fresh_signer_output(out_dir: Path, unsigned: Path,
                        before: dict[str, tuple[int, int]]) -> list[Path]:
    """The candidates that are NEW or CHANGED since the snapshot (R8-4: a
    stale file from an earlier failed run was accepted verbatim when the
    signer exited 0 writing nothing; a signer that overwrites a stale
    same-name file still counts via mtime/size)."""
    return [c for c in signer_output_candidates(out_dir, unsigned) if is_fresh(c, before)]


def is_fresh(c: Path, before: dict[str, tuple[int, int]]) -> bool:
    """True when *c* is new or changed since the *before* snapshot."""
    now = (c.stat().st_mtime_ns, c.stat().st_size)
    return c.name not in before or now != before[c.name]


class SigningHandler:
    """APK signing handler using uber-apk-signer."""

    def apk_sign(self, args: dict) -> dict:
        apk_paths = [str(p) for p in (args.get("apk_paths") or [])]
        apk_path = args.get("apk_path", "")
        if bool(apk_path) == bool(apk_paths):
            return {"status": "error", "tool": "uber-apk-signer", "reason": "bad_arguments",
                    "error": "give apk_path (one APK) or apk_paths (a split set), not both"}
        if not apk_paths:
            return self._sign_one(apk_path)
        return self.sign_set(apk_paths)

    def sign_set(self, apk_paths: list[str]) -> dict:
        """Sign every APK of a split set with the same key; one failure fails the whole call (GAP-24).

        Splits must share the base's signer, so the untouched (already signed) parts are re-signed too.
        """
        if len(set(apk_paths)) != len(apk_paths):
            return {"status": "error", "tool": "uber-apk-signer", "reason": "bad_arguments",
                    "error": "apk_paths names the same file twice"}
        missing = [p for p in apk_paths if not Path(p).is_file()]
        if missing:
            return {"status": "error", "tool": "uber-apk-signer", "reason": "file_not_found",
                    "error": f"apk_paths: not found: {', '.join(missing)}"}
        results = []
        for path in apk_paths:
            one = self._sign_one(path, allow_resign=True)
            if one.get("status") != "ok":
                return {"status": one.get("status", "error"), "tool": "uber-apk-signer",
                        "reason": one.get("reason", "sign_failed"),
                        "error": f"{path}: {one.get('error')}",
                        "output": {"failed": path, "signed_before_failure": results},
                        **({"hint": one["hint"]} if one.get("hint") else {})}
            results.append(one["output"])
        signed = [r["signed_path"] for r in results]
        return {
            "status": "ok",
            "tool": "uber-apk-signer",
            "output": {
                "apk_paths": apk_paths,
                "signed": results,
                "signed_paths": signed,
                "signer": "one key for every part ([signing] keystore, or uber-apk-signer's debug key)",
                "install": {"tool": "adb_install", "apk_paths": signed},
            },
        }

    def _sign_one(self, apk_path: str, allow_resign: bool = False) -> dict:
        refused = signing_config_error()
        if refused is not None:
            return refused
        cfg = _load_config()
        jar_path = cfg.get("jar_path", "uber-apk-signer.jar")

        if not Path(jar_path).exists():
            return {
                "status": "missing_tool",
                "tool": "uber-apk-signer",
                "error": f"uber-apk-signer jar not found at '{jar_path}'.",
                "hint": "Run android-re-mcp --setup, or set [signing].jar_path in ~/.config/android-re-mcp/config.toml.",
            }
        if not apk_path or not Path(apk_path).is_file():
            return {
                "status": "error",
                "tool": "uber-apk-signer",
                "error": f"apk_path '{apk_path}' not found",
            }

        # Sign into the private scratch dir: the signer writes
        # '<stem>-aligned-debugSigned.apk' (+ '.idsig') next to its input
        # by default, and the old code reported a '<stem>_signed.apk' path
        # that the signer never produced. The private dir is snapshotted
        # first so only a fresh output can count. One dir per input
        # (artifact_key = stem + hash of path/size/mtime): a shared dir let
        # a/app.apk and b/app.apk, or any two base.apk, overwrite each
        # other's signed output and return the same path (pass-2 F-26).
        # Java's zip code refuses entries with bit 0 set (invalid CEN header) even
        # after signing; strip fake encryption flags on a scratch copy first, as
        # the dex tools already do, and sign that copy.
        tmp_in = Path(tempfile.mkdtemp(prefix="apk-sign-in-", dir=data_dir()))
        try:
            sign_input = Path(apk_path)
            flags_cleared = clear_encryption_flags(apk_path, tmp_in / Path(apk_path).name)
            if flags_cleared:
                sign_input = tmp_in / Path(apk_path).name

            out_dir = scratch_dir("signing", artifact_key(apk_path))
            (tmp_in / "aligned").mkdir()
            aligned = tmp_in / "aligned" / Path(apk_path).name
            try:
                aligned_by = align_apk(sign_input, aligned)
                sign_input, skip_zipalign = aligned, True
            except (OSError, zipfile.BadZipFile, ValueError, RuntimeError) as exc:
                aligned_by, skip_zipalign = f"not pre-aligned ({exc}); the signer's zipalign -p ran", False
            before = snapshot_dir(out_dir)
            cmd = sign_command(str(sign_input), out_dir=str(out_dir), allow_resign=allow_resign,
                               skip_zipalign=skip_zipalign)

            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=_TIMEOUT, stdin=subprocess.DEVNULL)
            except subprocess.TimeoutExpired:
                return {"status": "error", "tool": "uber-apk-signer", "error": "Timeout after 120s"}
            except FileNotFoundError:
                return {"status": "missing_tool", "tool": "uber-apk-signer",
                        "error": "java not found on PATH; uber-apk-signer needs it.",
                        "hint": "Install a JDK/JRE 17+ (e.g. sudo apt install default-jre)."}
            except Exception as exc:  # noqa: BLE001
                return {"status": "error", "tool": "uber-apk-signer", "error": str(exc)}

            def _no_jvm_banner(text: str) -> str:
                return "\n".join(line for line in (text or "").splitlines()
                                 if not line.startswith("Picked up "))

            if proc.returncode != 0:
                return {
                    "status": "error",
                    "tool": "uber-apk-signer",
                    "output": {"apk_path": apk_path, "signed_path": None},
                    "raw": proc.stdout,
                    "error": _no_jvm_banner(proc.stderr or proc.stdout),
                }

            matches = fresh_signer_output(out_dir, sign_input, before)
            if len(matches) != 1:
                stale = len(signer_output_candidates(out_dir, sign_input))
                return {
                    "status": "error",
                    "tool": "uber-apk-signer",
                    "output": {"apk_path": apk_path, "signed_path": None},
                    "raw": proc.stdout,
                    "error": (f"the signer exited 0 but {len(matches)} fresh signed outputs "
                              f"matched ({stale} pre-existing file(s) not counted); expected "
                              "exactly one new '<unsigned>-*Signed.apk' in the "
                              "private signing dir"),
                }

            signed = matches[0]
            idsig = signed.with_name(signed.name + ".idsig")
            if skip_zipalign:
                signed, idsig = _keep_aligned_name(signed, idsig, sign_input.stem)
            return {
                "status": "ok",
                "tool": "uber-apk-signer",
                "output": {
                    "apk_path": apk_path,
                    "signed_path": str(signed),
                    "idsig": str(idsig) if idsig.is_file() else None,
                    "aligned_by": aligned_by,
                    **({"encryption_flags_cleared": True} if flags_cleared else {}),
                },
                "raw": proc.stdout,
            }
        finally:
            shutil.rmtree(tmp_in, ignore_errors=True)

    def apk_rebuild_sign(self, args: dict) -> dict:
        smali_dir = args.get("smali_dir", "")
        if not smali_dir or not Path(smali_dir).is_dir():
            return {"status": "error", "tool": "apk_rebuild_sign",
                    "error": f"smali_dir '{smali_dir}' is not a folder"}
        from android_re_mcp.handlers.apktoolbin import resolve_apktool

        resolved = resolve_apktool("apk_rebuild_sign")
        if isinstance(resolved, dict):
            return resolved
        prefix, _version = resolved

        rebuilt_apk = smali_dir.rstrip("/\\") + "_rebuilt.apk"
        try:
            proc = subprocess.run(
                [*prefix, "b", smali_dir, "-o", rebuilt_apk, "-f"],
                capture_output=True, text=True, errors="replace", timeout=_TIMEOUT,
                       stdin=subprocess.DEVNULL,
            )
            if proc.returncode != 0:
                return {"status": "error", "tool": "apktool", "error": jvm_text(proc.stderr) or proc.stdout}
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "apktool", "error": "Rebuild timeout after 120s"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "apktool", "error": str(exc)}

        return self.apk_sign({"apk_path": rebuilt_apk})
