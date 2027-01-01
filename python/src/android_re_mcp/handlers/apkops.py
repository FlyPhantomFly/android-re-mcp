"""
handlers/apkops.py — APK-entry surgery, signatures, resource tables and
build checks. The MT-MCP adoption batch (see the MT MCP implementation
plan in ~/jadx-emu/protected_apks/test_apks/mt_mcp/): the tools MT's
capture proved missing here, minus everything android-re-mcp already
answered.

Conventions carried over from that plan:
* absolute paths; first in-place write creates a `.bak`
* per-op results — one bad op never fails the batch
* `expected_hex` guards on byte-level patches (stale-offset protection)
* pure stdlib first (zip ops), androguard for ARSC (silenced — its debug
  logging is extremely loud), apksigner/openssl for signatures
"""

from __future__ import annotations

import base64
import copy
import glob
import hashlib
import json
import logging
import os
import posixpath
import re
import shutil
import stat
import subprocess
import tempfile
import time
import zipfile
import zlib
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

from android_re_mcp.handlers.caps import cap_items
from android_re_mcp.clitools import find_cli, jvm_text
from android_re_mcp.handlers import zipstruct
from android_re_mcp.handlers.sosec import checksec_data
from android_re_mcp.handlers.apkscan import (
    is_native_lib,
    native_lib_alignment,
    so_alignment_extra,
    open_apk,
    ENTRY_CAP_ENV,
    entry_cap_mb,
    entry_over_cap,
    PayloadTooLarge,
    _read_entry,
    read_entry_ex,
    read_file_capped,
    sha256_file,
    skip_reason_text,
)
from android_re_mcp.paths import artifact_key, data_dir, scratch_dir, tools_dir
_CRC_CHUNK = 1024 * 1024  # streamed CRC check chunk

_TIMEOUT = 600


def _coerce_int(raw: object, default: int, lo: int, hi: int) -> int:
    """Coerce an optional integer argument into [lo, hi].

    ``raw is None`` → default; an explicit 0 stays 0 (the old
    ``int(args.get("x", d) or d)`` idiom turned an explicit 0 into the
    default); non-numeric values fall back to the default instead of
    raising past the handler.
    """
    if raw is None:
        return max(lo, min(default, hi))
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return max(lo, min(default, hi))
    return max(lo, min(value, hi))


_MAX_RESOURCE_IDS = 20  # resource_read: ids per call
_MAX_VARIANTS = 40  # resource_read: configurations shown per id
_XREF_MATCH_CAP = 500  # resource_xref's match-walk cap, reported honestly
logger = logging.getLogger(__name__)


def _read_umask() -> int:
    """The process umask, read once at import (os.umask can only be read by setting it)."""
    mask = os.umask(0o022)
    os.umask(mask)
    return mask


_UMASK = _read_umask()


class ApkOpsHandler:
    """Stateless APK/zip/resource operations (asyncio.to_thread pool)."""

    # ── apk_read_signature ────────────────────────────────────────────────

    def apk_read_signature(self, args: dict) -> dict:
        """[TOOL] Read signing metadata: schemes, signers, digests, validity."""
        apk_path = args.get("apk_path", "")
        if not Path(apk_path).is_file():
            return {"status": "error", "tool": "apk_read_signature",
                    "error": f"apk_path '{apk_path}' not found"}

        out: dict = {"apk": apk_path, "ok": True}
        # Android ignores the "version needed to extract" field, so apksigner
        # below may still verify the archive even when CPython's zipfile
        # refuses to open it. Note the tamper honestly instead of crashing.
        not_a_zip: str | None = None
        try:
            with zipfile.ZipFile(apk_path) as z:
                z.namelist()
        except NotImplementedError as exc:
            out.setdefault("warnings", []).append(
                f"stdlib zipfile cannot read this archive: {exc} (Android ignores "
                "the field; apksigner may still verify it)")
        except zipfile.BadZipFile as exc:
            # pass-6 F-93: a file that is not a zip at all answered ok with "ok": true.
            # apksigner keeps the last word (it has its own zip reader), but unless it
            # verifies the file this is an error, not a signature report.
            not_a_zip = str(exc)
        apksigner = find_cli("apksigner")
        if apksigner:
            try:
                proc = subprocess.run(
                    [apksigner, "verify", "--print-certs", "--verbose", apk_path],
                    capture_output=True, text=True, errors="replace", timeout=120,
                    stdin=subprocess.DEVNULL,
                )
                # R7-7: the exit code decides — a crashing or unfamiliar-failing
                # apksigner must not report a verified APK (1.10.0 read
                # verifies from the absence of "DOES NOT VERIFY" in the text).
                out["verifies"] = proc.returncode == 0
                if proc.returncode != 0:
                    out["verify_error"] = (jvm_text(proc.stderr) or proc.stdout.strip())[:400]
                out["schemes"] = self._parse_schemes(proc.stdout)
                signers = self._parse_apksigner_certs(proc.stdout)
                if signers:
                    out["signers"] = signers
                apksigner_warnings = [l.strip() for l in proc.stdout.splitlines()
                                      if l.strip().startswith("WARNING")]
                if apksigner_warnings:
                    # extend, don't assign: an earlier warning (the tamper
                    # probe) must survive the apksigner stage
                    out.setdefault("warnings", []).extend(apksigner_warnings[:10])
            except subprocess.TimeoutExpired:
                out.setdefault("warnings", []).append("apksigner timed out after 120s")
            except Exception as exc:  # noqa: BLE001
                out.setdefault("warnings", []).append(f"apksigner failed: {exc}")
        else:
            out.setdefault("warnings", []).append(
                "apksigner not on PATH — scheme matrix unavailable "
                "(install Android build-tools for the full picture)")

        # openssl path for subject/issuer/validity/key details from META-INF certs
        openssl = find_cli("openssl")
        meta_signers = self._meta_inf_signers(apk_path)
        if openssl and meta_signers:
            try:
                with open_apk(apk_path) as z:
                    details = []
                    cap = entry_cap_mb()
                    for name in meta_signers[:4]:
                        cert_der, why = read_entry_ex(z, z.getinfo(name), cap)
                        if cert_der is None:
                            out.setdefault("notes", []).append(
                                f"{name}: skipped, {skip_reason_text(why, cap)}")
                            continue
                        detail = self._openssl_cert_details(openssl, cert_der)
                        detail["file"] = name
                        details.append(detail)
                    out.setdefault("signers", [])
                    for detail in details:
                        if detail not in out["signers"]:
                            out["signers"].append(detail)
            except (OSError, NotImplementedError, zipfile.BadZipFile, KeyError) as exc:
                out.setdefault("warnings", []).append(f"openssl cert read failed: {exc}")
        elif not meta_signers and not apksigner:
            out["verifies"] = False
            out["note"] = "no v1 META-INF certificate and no apksigner — cannot verify; " \
                          "the APK may be v2/v3-only (install build-tools for that)"
        if not_a_zip is not None and not out.get("verifies"):
            error = {"status": "error", "tool": "apk_read_signature",
                     "error": f"'{apk_path}' is not a zip archive, so it is not an APK ({not_a_zip})"}
            if out.get("verify_error"):
                error["verify_error"] = out["verify_error"]
            return error
        return {"status": "ok", "tool": "apk_read_signature", "output": out}

    @staticmethod
    def _parse_schemes(stdout: str) -> dict:
        """apksigner verify --verbose's scheme matrix.

        Real lines (build-tools 34.0.0, captured live — see
        tests/fixtures/apksigner_outputs_PROVENANCE.md):
            Verified using v1 scheme (JAR signing): true
            Verified using v2 scheme (APK Signature Scheme v2): true
            Verified using v3.1 scheme (APK Signature Scheme v3.1): false
            Verified for SourceStamp: false
        """
        schemes = {}
        patterns = {
            "v1": r"Verified using v1 [Ss]cheme \(JAR signing\)\s*:\s*(\w+)",
            "v2": r"Verified using v2 [Ss]cheme \(APK Signature Scheme v2\)\s*:\s*(\w+)",
            "v3": r"Verified using v3 [Ss]cheme \(APK Signature Scheme v3\)\s*:\s*(\w+)",
            "v3_1": r"Verified using v3\.1 [Ss]cheme \(APK Signature Scheme v3\.1\)\s*:\s*(\w+)",
            "v4": r"Verified using v4 [Ss]cheme \(APK Signature Scheme v4\)\s*:\s*(\w+)",
            "sourceStamp": r"Verified for SourceStamp\s*:\s*(\w+)",
        }
        for key, pattern in patterns.items():
            m = re.search(pattern, stdout)
            if m:
                # ': false' is a real answer (the scheme is absent or did
                # not verify) — it is reported as False, not dropped
                schemes[key] = m.group(1).strip().lower() == "true"
        return schemes

    @staticmethod
    def _parse_apksigner_certs(stdout: str) -> list[dict]:
        """Parse the signer blocks of apksigner verify --print-certs --verbose.

        Real block headers (ApkSignerTool bytecode + live captures):
            Signer #1 certificate DN: CN=Android Debug, …
            Signer (minSdkVersion=28) certificate DN: …   (v3 rotation)
            Signer (minSdkVersion=33, maxSdkVersion=2147483647) certificate
            DN: …   (v3.1 rotation, real capture — pass-2 F-54)
        'Source Stamp Signer certificate …' is intentionally NOT a numbered
        signer (apksigner's own 'Number of signers:' excludes it).
        """
        signers = []
        blocks = re.split(
            r"(?=Signer (?:#\d+|\(minSdkVersion=\d+(?:, maxSdkVersion=\d+)?\)) certificate DN:)", stdout)
        for block in blocks[1:]:
            dn = re.search(r"certificate DN:\s*(.+)", block)
            sha256 = re.search(r"certificate SHA-256 digest:\s*([0-9a-fA-F]+)", block)
            sha1 = re.search(r"certificate SHA-1 digest:\s*([0-9a-fA-F]+)", block)
            md5 = re.search(r"certificate MD5 digest:\s*([0-9a-fA-F]+)", block)
            if dn:
                signer: dict = {"subject_dn": dn.group(1).strip(),
                                "sha256": sha256.group(1) if sha256 else None,
                                "sha1": sha1.group(1) if sha1 else None,
                                "md5": md5.group(1) if md5 else None}
                rotation = re.search(r"Signer \(minSdkVersion=(\d+)"
                                     r"(?:, maxSdkVersion=(\d+))?\)", block)
                if rotation:
                    signer["min_sdk_version"] = int(rotation.group(1))
                    if rotation.group(2) is not None:
                        signer["max_sdk_version"] = int(rotation.group(2))
                signers.append(signer)
        return signers

    @staticmethod
    def _meta_inf_signers(apk_path: str) -> list[str]:
        try:
            with zipfile.ZipFile(apk_path) as z:
                return sorted(n for n in z.namelist()
                              if n.upper().startswith("META-INF/")
                              and (n.upper().endswith((".RSA", ".DSA", ".EC"))))
        except (OSError, NotImplementedError, zipfile.BadZipFile):
            return []

    @staticmethod
    def _openssl_cert_details(openssl: str, pkcs7_der: bytes) -> dict:
        """The signer certificate inside a META-INF signature block (PKCS#7)."""
        try:
            proc = subprocess.run(
                [openssl, "pkcs7", "-inform", "DER", "-print_certs", "-text"],
                input=pkcs7_der, capture_output=True, timeout=30,
            )
            # a failed openssl used to yield an all-None detail dict —
            # name the failure instead (sweep B: honest status)
            if proc.returncode != 0:
                stderr = (proc.stderr or b"").decode("utf-8", errors="replace")
                return {"error": f"openssl exited {proc.returncode}: {stderr.strip()[:200]}"}
            text = proc.stdout.decode("utf-8", errors="replace")
        except Exception as exc:  # noqa: BLE001
            return {"error": f"openssl failed: {exc}"}

        def grab(pattern: str) -> str | None:
            m = re.search(pattern, text)
            return m.group(1).strip() if m else None

        subject = grab(r"Subject:\s*(.+?)(?:\n|$)")
        issuer = grab(r"Issuer:\s*(.+?)(?:\n|$)")
        # a short serial prints as "4096 (0x1000)", a long one as colon-separated hex on the next line
        serial = grab(r"Serial Number:\s*-?\d+ \(-?0x([0-9a-fA-F]+)\)") \
            or grab(r"Serial Number:\s*\n?\s*([0-9a-fA-F:]+)")
        not_before = grab(r"Not Before:\s*(.+)")
        not_after = grab(r"Not After\s*:\s*(.+)")
        key_alg = grab(r"Public Key Algorithm:\s*(.+)")
        key_bits = grab(r"(?:Public-Key|Public Key):\s*\((\d+) bit\)")
        sig_alg = grab(r"Signature Algorithm:\s*(.+)")
        # The digest apksigner and keytool print: over the certificate, not the signature block around it.
        pem = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", text, re.DOTALL)
        sha256 = hashlib.sha256(base64.b64decode(pem.group(1))).hexdigest() if pem else None
        return {"subject": subject, "issuer": issuer,
                "serial_hex": serial.replace(":", "") if serial else None,
                "not_before": not_before, "not_after": not_after,
                "key_alg": key_alg, "key_bits": int(key_bits) if key_bits else None,
                "sig_alg": sig_alg, "cert_sha256": sha256}

    # ── zip_test ──────────────────────────────────────────────────────────

    def zip_test(self, args: dict) -> dict:
        """[TOOL] Full zip/APK integrity audit: CRC every entry, dupes, methods."""
        zip_path = args.get("zip_path") or args.get("apk_path") or ""
        if not Path(zip_path).is_file():
            return {"status": "error", "tool": "zip_test",
                    "error": f"zip_path '{zip_path}' not found"}
        try:
            with open(zip_path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                fh.seek(max(0, size - _CRC_CHUNK))
                tail = fh.read()  # the EOCD lives in the last 64 KB; 1 MB is plenty
            with zipfile.ZipFile(zip_path) as z:
                infos = z.infolist()
                methods: dict[str, int] = {}
                duplicates: list[str] = []
                bad: list[dict] = []
                truncated_entries: list[dict] = []
                encrypted: list[str] = []
                compressed = uncompressed = 0
                seen: set[str] = set()
                directories = 0
                methods_by_entry: dict[str, str] = {}
                for info in infos:
                    if info.filename in seen:
                        duplicates.append(info.filename)
                    seen.add(info.filename)
                    if info.filename.endswith("/"):
                        directories += 1
                    method = {zipfile.ZIP_STORED: "store",
                              zipfile.ZIP_DEFLATED: "deflate",
                              zipfile.ZIP_BZIP2: "bzip2",
                              zipfile.ZIP_LZMA: "lzma"}.get(info.compress_type,
                                                            f"method{info.compress_type}")
                    methods[method] = methods.get(method, 0) + 1
                    methods_by_entry[info.filename] = method
                    compressed += info.compress_size
                    uncompressed += info.file_size
                    if info.flag_bits & 0x1:
                        encrypted.append(info.filename)
                    if not info.filename.endswith("/"):
                        try:
                            # streamed; stops at the entry cap (0 disables) and
                            # reports the entry as truncated instead of CRC-ing
                            # a zip bomb to the end (R7-12)
                            limit_mb = entry_cap_mb()
                            read_total = 0
                            truncated = False
                            with z.open(info) as fh:
                                while True:
                                    chunk = fh.read(_CRC_CHUNK)
                                    if not chunk:
                                        break
                                    read_total += len(chunk)
                                    if limit_mb and read_total > limit_mb * (1024 * 1024):
                                        truncated = True
                                        break
                            if truncated:
                                truncated_entries.append(
                                    {"name": info.filename,
                                     "reason": (f"CRC check stopped at the {limit_mb} MB entry cap "
                                                f"after {read_total // (1024 * 1024)} MB — raise "
                                                "ANDROID_RE_MCP_MAX_ENTRY_MB to verify fully")})
                        except Exception as exc:  # noqa: BLE001
                            bad.append({"name": info.filename, "reason": str(exc)[:200]})
                # trailing bytes after the EOCD record
                eocd = tail.rfind(b"PK\x05\x06")
                trailing = 0
                if eocd != -1 and eocd + 22 <= len(tail):
                    comment_len = int.from_bytes(tail[eocd + 20:eocd + 22], "little")
                    trailing = size - ((size - len(tail)) + eocd + 22 + comment_len)

                # structural inspection beyond CRCs (stdlib only): fake
                # encryption, APKEditor marker paths, path aliases, header
                # mismatches. `ok` keeps its exact semantics; structural_ok
                # adds the hostile-archive view.
                struct = zipstruct.inspect(zip_path)
                anomalies = struct["anomalies"]
                fake_enc = struct["fake_encryption"]
                severe = bool(fake_enc["count"]) or any(
                    a["code"] in ("PATH_DOTDOT", "BAD_LOCAL_OFFSET") for a in anomalies)

                out: dict = {
                    "zip": zip_path, "ok": not bad and not duplicates,
                    "structural_ok": not severe and not bad and not duplicates,
                    "archive_anomalies": anomalies,
                    "truncated": truncated_entries,
                    "entries": len(infos), "directories": directories,
                    "compressed": compressed, "uncompressed": uncompressed,
                    "ratio": round(uncompressed / compressed, 3) if compressed else None,
                    "methods": methods, "duplicates": duplicates,
                    "bad": bad, "trailing_bytes": trailing,
                }
                if encrypted:
                    shown, info_ = cap_items(encrypted, "narrow by reading a specific entry")
                    out["encrypted"] = shown
                    out["encrypted_count"] = info_["total"]
                if fake_enc["count"]:
                    shown_p, info_p = cap_items(fake_enc.get("proofs", []),
                                                "narrow with zip_extract on one entry")
                    out["fake_encryption"] = {"count": fake_enc["count"],
                                              "entries": fake_enc["entries"],
                                              "evidence": fake_enc["evidence"],
                                              "proofs": shown_p,
                                              "proofs_total": info_p["total"]}
                # APK-specific observations
                if zip_path.lower().endswith(".apk"):
                    # flag only dex entries that are THEMSELVES stored
                    # (1.10.0 collected every dex name whenever ANY entry
                    # was stored — a deflated dex got mislabeled)
                    store_dex = [n for n, m in methods_by_entry.items()
                                 if n.startswith("classes") and n.endswith(".dex") and m == "store"]
                    apk_warnings = []
                    if store_dex:
                        apk_warnings.append(
                            f"STORE-only dex entries: {', '.join(sorted(store_dex)[:4])} "
                            "(alignment smell — unzip before analyzing if offsets matter)")
                    if apk_warnings:
                        out["apk_notes"] = apk_warnings
                return {"status": "ok", "tool": "zip_test", "output": out}
        except NotImplementedError as exc:
            # CPython refuses a tampered "version needed to extract"; Android ignores
            # the field. Answer honestly instead of crashing on the stdlib error.
            return {"status": "error", "tool": "zip_test",
                    "error": f"unsupported zip: {exc} (Android ignores the field — "
                            "treat the archive as untrusted)"}
        except zipfile.BadZipFile as exc:
            return {"status": "error", "tool": "zip_test", "error": f"bad zip: {exc}"}
        except OSError as exc:
            return {"status": "error", "tool": "zip_test", "error": str(exc)}

    # ── zip_extract ───────────────────────────────────────────────────────

    def zip_extract(self, args: dict) -> dict:
        """[TOOL] Extract named zip/APK entries, traversal-safe, byte-faithful."""
        zip_path = args.get("zip_path") or args.get("apk_path") or ""
        entries = args.get("entries") or []
        out_dir = args.get("output_dir") or self._default_dir(zip_path, "_extract")
        overwrite = bool(args.get("overwrite", False))
        if not Path(zip_path).is_file():
            return {"status": "error", "tool": "zip_extract",
                    "error": f"zip_path '{zip_path}' not found"}
        if not entries or not isinstance(entries, list):
            return {"status": "error", "tool": "zip_extract",
                    "error": "entries must be a non-empty JSON array of entry names"}

        results: list[dict] = []
        dest = Path(out_dir)
        cap_mb = entry_cap_mb()
        try:
            # Read as Android reads an APK: an entry that only carries the encryption flag
            # extracts as the plain data it is (pass-5 F-85). A really encrypted entry fails
            # its decompression or its CRC below and is reported per entry.
            with open_apk(zip_path) as z:
                for entry in entries:
                    entry = str(entry)
                    result = {"entry": entry}
                    rel = entry.replace("\\", "/").lstrip("/")
                    target = dest / rel
                    # zip-slip and shape checks before any read
                    if ".." in Path(rel).parts or Path(rel).is_absolute() or ":" in rel.split("/")[0]:
                        result.update({"ok": False, "error": "zip-slip refused"})
                        results.append(result)
                        continue
                    resolved_parent = target.parent.resolve()
                    dest_resolved = dest.resolve()
                    if resolved_parent != dest_resolved and dest_resolved not in resolved_parent.parents:
                        result.update({"ok": False, "error": "path escapes the output folder"})
                        results.append(result)
                        continue
                    try:
                        info = z.getinfo(entry)
                    except KeyError:
                        result.update({"ok": False, "error": "entry not found"})
                        results.append(result)
                        continue
                    if entry_over_cap(info, cap_mb):
                        result.update({"ok": False, "error": (
                            f"entry is {info.file_size / (1024 * 1024):.1f} MB, above the "
                            f"{cap_mb} MB entry cap (raise {ENTRY_CAP_ENV}, or set it to 0 to disable)"
                        )})
                        results.append(result)
                        continue
                    if target.is_file() and not overwrite:
                        result.update({"ok": False, "error": "already exists (overwrite=false)"})
                        results.append(result)
                        continue
                    if target.is_symlink():
                        # a symlink at the final component would be followed by open()
                        result.update({"ok": False, "error": "symlink in the way"})
                        results.append(result)
                        continue
                    if info.is_dir() or entry.endswith("/"):
                        # Directory entries are directories, not zero-byte
                        # files: creating a file here makes the next child
                        # entry fail with FileExistsError.
                        try:
                            target.mkdir(parents=True, exist_ok=True)
                            result.update({"ok": True, "directory": True,
                                           "path": str(target)})
                        except OSError as exc:
                            result.update({"ok": False, "error": str(exc)})
                        results.append(result)
                        continue
                    if info.flag_bits & 0x1:
                        result["encryption_flag"] = True
                    partial: Path | None = None
                    try:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        # stream: the entry is never held in memory. It goes to a temporary file beside the
                        # target and replaces it only once it has read whole, so overwrite=true never loses
                        # the existing file to an entry that turns out not to read.
                        with z.open(info) as src:
                            fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".part",
                                                            dir=target.parent)
                            partial = Path(tmp_name)
                            with os.fdopen(fd, "wb") as fh:
                                shutil.copyfileobj(src, fh)
                        os.chmod(partial, 0o666 & ~_UMASK)  # mkstemp makes it 0600; a plain open() would not
                        os.replace(partial, target)
                        partial = None
                        result.update({"ok": True, "path": str(target),
                                       "bytes": info.file_size})
                    except (OSError, RuntimeError, zipfile.BadZipFile, zlib.error, EOFError) as exc:
                        # (RuntimeError covers NotImplementedError: an unsupported compression method)
                        # one bad entry never aborts the batch or hides prior writes
                        if partial is not None:
                            partial.unlink(missing_ok=True)  # no half-written file left behind
                        message = str(exc)
                        if info.flag_bits & 0x1:
                            message += " (the entry carries the encryption flag and its data does not read as plain: really encrypted, or damaged)"
                        result.update({"ok": False, "error": message})
                    results.append(result)
        except zipfile.BadZipFile as exc:
            return {"status": "error", "tool": "zip_extract", "error": f"bad zip: {exc}"}
        except OSError as exc:
            return {"status": "error", "tool": "zip_extract", "error": str(exc)}

        ok_count = sum(1 for r in results if r.get("ok") and not r.get("directory"))
        directories = sum(1 for r in results if r.get("ok") and r.get("directory"))
        out = {"zip": zip_path, "out_dir": out_dir, "results": results,
               "extracted": ok_count, "directories": directories, "total": len(results)}
        failed = sum(1 for r in results if not r.get("ok"))
        if failed:
            out["note"] = f"{failed} entries failed — per-entry errors above, prior entries kept"
        return {"status": "ok", "tool": "zip_extract", "output": out}

    # ── zip_update ────────────────────────────────────────────────────────

    def zip_update(self, args: dict) -> dict:
        """[TOOL] Add/replace/patch/rename/delete zip entries; others byte-identical."""
        zip_path = args.get("zip_path") or args.get("apk_path") or ""
        ops = args.get("ops")
        out_path = args.get("output_apk")
        expected_sha = args.get("expected_sha256")
        if not Path(zip_path).is_file():
            return {"status": "error", "tool": "zip_update",
                    "error": f"zip_path '{zip_path}' not found"}
        if not isinstance(ops, list) or not ops:
            return {"status": "error", "tool": "zip_update",
                    "error": "ops must be a non-empty JSON array (add|replace|patch|rename|delete)"}

        if expected_sha:
            actual = sha256_file(zip_path)
            if actual.lower() != expected_sha.lower():
                return {"status": "error", "tool": "zip_update",
                        "error": f"expected_sha256 mismatch: file is {actual}"}

        target = Path(out_path) if out_path else Path(zip_path)

        try:
            # read as Android reads an APK: a fake encryption flag does not stop the edit
            src = open_apk(zip_path)
        except (zipfile.BadZipFile, OSError, NotImplementedError) as exc:
            return {"status": "error", "tool": "zip_update", "error": f"cannot read zip: {exc}"}

        try:
            all_infos = src.infolist()
            infos = {info.filename: info for info in all_infos}
            # Keying by name collapses duplicate-named entries, and the output
            # then holds one where the input held several. Duplicate names are
            # a known packer trick, so say what was dropped rather than losing
            # it silently.
            name_counts = Counter(info.filename for info in all_infos)  # one pass: an APK may hold 30,000 entries
            collapsed_duplicates = sorted(name for name, count in name_counts.items() if count > 1)
            # Bytes are held in memory only for entries an op reads or rewrites;
            # untouched entries stream from src to the output at write time (R5-1).
            # final[name] is the op's bytes (None = untouched/renamed, still in src);
            # source_of[name] is the archive entry the name currently maps to.
            final: dict[str, bytes | None] = {}
            source_of: dict[str, str] = {name: name for name in infos}
            order = list(infos.keys())
            results: list[dict] = []
            errors: list[dict] = []
            cap_mb = entry_cap_mb()

            def current_bytes(name: str) -> bytes:
                """An op's input bytes: in memory, or read (capped) from the source."""
                if final.get(name) is not None:
                    return final[name]
                # the over-cap rule is checked once per op, in
                # _refuse_over_cap_target, before current_bytes is called;
                # _read_entry applies the same cap again on the read itself
                info = infos[source_of[name]]
                data = _read_entry(src, info, cap_mb)
                if data is None:
                    raise ValueError(f"cannot read entry '{info.filename}' from the source archive")
                return data

            def _refuse_over_cap_target(name: str) -> None:
                """Ops that rewrite an entry are refused when it is over the cap."""
                if final.get(name) is not None:
                    return  # an earlier op already holds the bytes (an added entry has no source one)
                info = infos[source_of[name]]
                if entry_over_cap(info, cap_mb):
                    raise PayloadTooLarge(
                        f"entry is {info.file_size / (1024 * 1024):.1f} MB, above the "
                        f"{cap_mb} MB entry cap (raise {ENTRY_CAP_ENV}, or set it to 0 to disable)")

            for op in ops:
                if not isinstance(op, dict):
                    errors.append({"error": "each op must be a JSON object"})
                    continue
                op_type = op.get("op")
                try:
                    if op_type == "add":
                        name = str(op.get("entry_path", ""))
                        bad = self._entry_name_problem(name)
                        if bad:
                            raise ValueError(bad)
                        data = self._op_payload(op)
                        if name in source_of:
                            raise ValueError("entry already exists (use replace)")
                        final[name] = data
                        source_of[name] = name
                        order.append(name)
                        entry_res: dict = {"op": "add", "entry": name, "ok": True,
                                           "after_size": len(data)}
                        if self._is_meta_inf(name):
                            entry_res["warning"] = "META-INF entries affect signatures — re-sign with apk_sign"
                        results.append(entry_res)
                    elif op_type == "replace":
                        name = str(op.get("entry_path", ""))
                        bad = self._entry_name_problem(name)
                        if bad:
                            raise ValueError(bad)
                        data = self._op_payload(op)
                        if name not in source_of:
                            raise ValueError("entry not found (use add)")
                        _refuse_over_cap_target(name)
                        # current length without reading: in memory, else the source entry's size
                        held = final.get(name)
                        if held is not None:
                            before, changed = len(held), held != data
                        else:
                            source_info = infos[source_of[name]]
                            before = source_info.file_size
                            changed = before != len(data) or zlib.crc32(data) & 0xFFFFFFFF != source_info.CRC
                        final[name] = data
                        rep_res: dict = {"op": "replace", "entry": name, "ok": True,
                                         "before_size": before, "after_size": len(data),
                                         "changed": changed}
                        if self._is_meta_inf(name):
                            rep_res["warning"] = "META-INF entries affect signatures — re-sign with apk_sign"
                        results.append(rep_res)
                    elif op_type == "patch":
                        name = str(op.get("entry_path", ""))
                        if name not in source_of:
                            raise ValueError("entry not found")
                        _refuse_over_cap_target(name)
                        r = self._apply_patch_bytes(current_bytes(name), op)
                        if not r.get("ok"):
                            raise ValueError(r.get("error", "patch failed"))
                        final[name] = r["data"]
                        patch_res: dict = {"op": "patch", "entry": name, "ok": True,
                                           "byte_offset": r["byte_offset"],
                                           "before_size": r["before_size"],
                                           "after_size": r["after_size"]}
                        if self._is_meta_inf(name):
                            patch_res["warning"] = "META-INF entries affect signatures — re-sign with apk_sign"
                        results.append(patch_res)
                    elif op_type == "rename":
                        src_name, dst_name = str(op.get("from", "")), str(op.get("to", ""))
                        bad = self._entry_name_problem(dst_name)
                        if bad:
                            raise ValueError(bad)
                        if self._is_meta_inf(src_name) or self._is_meta_inf(dst_name):
                            raise ValueError("renaming META-INF entries breaks signatures — refused")
                        if src_name not in source_of:
                            raise ValueError("entry not found")
                        if dst_name in source_of:
                            raise ValueError("target entry exists")
                        final[dst_name] = final.pop(src_name, None)
                        source_of[dst_name] = source_of.pop(src_name)
                        order = [dst_name if n == src_name else n for n in order]
                        results.append({"op": "rename", "from": src_name, "to": dst_name, "ok": True})
                    elif op_type == "delete":
                        name = str(op.get("entry_path", ""))
                        if name not in source_of:
                            raise ValueError("entry not found")
                        final.pop(name, None)
                        del source_of[name]
                        order.remove(name)
                        del_res: dict = {"op": "delete", "entry": name, "ok": True}
                        if self._is_meta_inf(name):
                            del_res["warning"] = "deleting META-INF entries breaks signatures — re-sign"
                        results.append(del_res)
                    else:
                        raise ValueError("unknown op (add|replace|patch|rename|delete)")
                except (ValueError, TypeError) as exc:
                    errors.append({"op": op_type, "entry": op.get("entry_path") or op.get("from"),
                                   "error": str(exc)})

            applied = any(r.get("ok") for r in results)
            if not applied and out_path is None:
                # nothing to write: leave the file (and its folder, no .bak) as it was
                return {"status": "warning", "tool": "zip_update", "output": {
                    "zip": zip_path, "output": str(target), "results": results,
                    "final_sha256": sha256_file(target), "errors": errors,
                    "note": "no op was applied, so the file was not changed — see errors"}}
            if out_path is None or (target.exists() and target.samefile(zip_path)):
                bak = target.with_name(target.name + ".bak")
                if not bak.exists():
                    shutil.copy2(zip_path, bak)

            tmp = None
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp_name = tempfile.mkstemp(dir=str(target.parent),
                                                prefix=f".{target.name}.", suffix=".tmp")
                os.close(fd)
                tmp = Path(tmp_name)
                with zipfile.ZipFile(tmp, "w") as dst:

                    def aligned(info: zipfile.ZipInfo) -> zipfile.ZipInfo:
                        """A stored lib/<abi>/*.so gets its data on a 16 KB boundary (GAP-23); the old
                        padding is replaced. Every other entry is written as it was."""
                        if info.compress_type != zipfile.ZIP_STORED or not is_native_lib(info.filename):
                            return info
                        info = copy.copy(info)
                        info.extra = so_alignment_extra(dst.fp.tell(), info.filename)
                        return info

                    for name in order:
                        if name in final and final[name] is not None:
                            data = final[name]
                            info = infos.get(name)
                            if (info is not None and source_of.get(name) == name
                                    and zlib.crc32(data) & 0xFFFFFFFF == info.CRC):
                                dst.writestr(aligned(info), data)  # unchanged: original ZipInfo (compression kept)
                            else:
                                # changed/new: `writestr(name, …)` — fresh ZipInfo stamped
                                # now, the destination archive's own default compression
                                if is_native_lib(name) and dst.compression == zipfile.ZIP_STORED:
                                    fresh = zipfile.ZipInfo(name, date_time=time.localtime()[:6])
                                    fresh.compress_type = dst.compression
                                    fresh.external_attr = 0o600 << 16  # what writestr(name, …) sets
                                    dst.writestr(aligned(fresh), data)
                                else:
                                    dst.writestr(name, data)
                        else:
                            src_name = source_of[name]
                            if src_name == name:
                                # untouched: stream source → destination, ZipInfo preserved
                                with src.open(infos[name]) as fsrc, dst.open(aligned(infos[name]), "w") as fdst:
                                    shutil.copyfileobj(fsrc, fdst)
                            else:
                                # renamed: written as `writestr(name, …)` did — a fresh
                                # ZipInfo stamped now, the destination archive's own
                                # default compression
                                new_info = zipfile.ZipInfo(name, date_time=time.localtime()[:6])
                                new_info.compress_type = dst.compression
                                with src.open(infos[src_name]) as fsrc, dst.open(new_info, "w") as fdst:
                                    shutil.copyfileobj(fsrc, fdst)
                mode_from = target if target.exists() else Path(zip_path)
                os.chmod(tmp, stat.S_IMODE(mode_from.stat().st_mode))
                tmp.replace(target)
            except (zipfile.BadZipFile, OSError, RuntimeError, zlib.error, EOFError) as exc:
                # RuntimeError: an encrypted entry or an unsupported compression method;
                # zlib.error / EOFError: a damaged stream. All raise during streaming.
                return {"status": "error", "tool": "zip_update", "error": str(exc)}
            finally:
                # only our own private mkstemp path is ever removed
                if tmp is not None:
                    tmp.unlink(missing_ok=True)
        finally:
            src.close()

        out: dict = {"zip": zip_path, "output": str(target),
                     "results": results,
                     "final_sha256": sha256_file(target)}
        if collapsed_duplicates:
            out["collapsed_duplicates"] = collapsed_duplicates
            out["warning"] = (
                f"{len(collapsed_duplicates)} entry name(s) appeared more than once in the "
                "input; the output holds one entry per name, so the other copies are gone: "
                + ", ".join(collapsed_duplicates[:10])
            )
        if errors:
            out["errors"] = errors
            out["note"] = ("some ops failed — see errors; the rest were applied" if applied else
                           "no op was applied: the output is a copy of the input — see errors")
        return {"status": "ok" if applied else "warning", "tool": "zip_update", "output": out}

    @staticmethod
    def _is_meta_inf(name: str) -> bool:
        return posixpath.normpath(name).upper().startswith("META-INF/")

    @staticmethod
    def _entry_name_problem(name: str) -> str | None:
        """Why an entry name cannot be written, or None when it can (R7-4)."""
        if not name:
            return "entry name is empty"
        if "\x00" in name or "\\" in name:
            return f"entry name has forbidden characters: {name!r}"
        parts = name.split("/")
        if any(p == ".." for p in parts):
            return f"entry name must not contain '..': {name!r}"
        if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
            return f"entry name must be relative: {name!r}"
        return None

    @staticmethod
    def _op_payload(op: dict) -> bytes:
        """The op's bytes; raises ValueError with the honest reason."""
        from_file = op.get("from_file")
        if from_file:
            p = Path(from_file)
            if not p.is_file():
                raise ValueError(f"from_file not found: {from_file}")
            try:
                return read_file_capped(p)
            except PayloadTooLarge as exc:
                raise ValueError(str(exc)) from exc
        content = op.get("content")
        if content is not None:
            return str(content).encode("utf-8")
        raise ValueError("needs from_file (absolute path) or content")


    @staticmethod
    def _apply_patch_bytes(data: bytes, op: dict) -> dict:
        offset = op.get("byte_offset")
        expected_hex = str(op.get("expected_hex", "")).replace(" ", "").lower()
        replacement_hex = str(op.get("replacement_hex", "")).replace(" ", "").lower()
        if offset is None or not replacement_hex or not expected_hex:
            return {"ok": False, "error": "patch needs byte_offset, expected_hex and replacement_hex"}
        if isinstance(offset, bool) or not isinstance(offset, int):
            if isinstance(offset, str) and offset.strip().lstrip("-").isdigit():
                offset = int(offset.strip())
            else:
                return {"ok": False, "error": "byte_offset must be a non-negative integer"}
        try:
            replacement = bytes.fromhex(replacement_hex)
        except ValueError as exc:
            return {"ok": False, "error": f"bad patch values: {exc}"}
        if offset < 0:  # Python slices would count it from the end of the entry
            return {"ok": False, "error": f"byte_offset must not be negative ({offset})"}
        try:
            expected = bytes.fromhex(expected_hex)
        except ValueError as exc:
            return {"ok": False, "error": f"bad expected_hex: {exc}"}
        if len(expected) != len(replacement):
            return {"ok": False, "error": "expected_hex and replacement_hex must be the same length"}
        end = offset + len(expected)
        if end > len(data):
            return {"ok": False, "error": f"byte_offset beyond entry end ({len(data)} bytes)"}
        actual = data[offset:end]
        if actual != expected:
            return {"ok": False, "error": f"expected_hex mismatch — bytes at 0x{offset:x} are "
                                          f"{actual.hex()}, not {expected.hex()}"}
        return {"ok": True, "data": data[:offset] + replacement + data[end:],
                "byte_offset": offset, "before_size": len(data), "after_size": len(data)}

    # ── apk_build_check ───────────────────────────────────────────────────

    def apk_build_check(self, args: dict) -> dict:
        """[TOOL] Pre-build linting: manifest, resources, dex, pending edits."""
        smali_dir = args.get("smali_dir", "")
        apk_path = args.get("apk_path", "")
        if not smali_dir and not apk_path:
            return {"status": "error", "tool": "apk_build_check",
                    "error": "provide smali_dir (an apktool decompile) or apk_path"}
        # pass-6 F-94: a missing APK or a directory passed as apk_path checked nothing and
        # answered ok: true; a smali_dir that is not a directory only said "manifest missing".
        if smali_dir and not Path(smali_dir).is_dir():
            return {"status": "error", "tool": "apk_build_check",
                    "error": f"smali_dir '{smali_dir}' is not a directory (pass an apktool decompile)"}
        if not smali_dir and not Path(apk_path).is_file():
            return {"status": "error", "tool": "apk_build_check",
                    "error": f"apk_path '{apk_path}' not found or not a file"}
        blockers: list[dict] = []
        warnings: list[dict] = []
        stats: dict = {"manifest_ok": None, "resources_ok": None, "dex_ok": None,
                       "pending_edits": []}

        base = Path(smali_dir) if smali_dir else Path(apk_path)
        # 1. pending-edit detection: .bak files left by dex_patch/dex_swap/smali_patch
        pending = sorted(str(p) for p in base.rglob("*.bak")) if base.is_dir() else \
            sorted(str(p) for p in base.parent.glob(glob.escape(base.name) + "*.bak"))
        stats["pending_edits"] = pending[:10]
        if pending:
            warnings.append({"code": "PENDING_EDITS",
                             "message": f"{len(pending)} .bak backup(s) found — uncommitted edits?",
                             "files": pending[:10]})

        # 2. manifest
        manifest_rel = base / "AndroidManifest.xml"
        manifest_bytes = None
        if smali_dir:
            if manifest_rel.is_file():
                try:
                    manifest_bytes = read_file_capped(manifest_rel)
                except PayloadTooLarge as exc:
                    blockers.append({"code": "MANIFEST_OVER_CAP",
                                     "message": str(exc),
                                     "fix_hint": "raise ANDROID_RE_MCP_MAX_FILE_MB to check it"})
            else:
                blockers.append({"code": "MANIFEST_MISSING",
                                 "message": "AndroidManifest.xml not in the decompile",
                                 "fix_hint": "re-run apk_decompile"})
        elif apk_path and Path(apk_path).is_file():
            try:
                with open_apk(apk_path) as z:
                    if "AndroidManifest.xml" not in z.namelist():
                        blockers.append({"code": "MANIFEST_MISSING",
                                         "message": "AndroidManifest.xml is not in the APK",
                                         "fix_hint": "rebuild it; a split bundle needs apk_merge_splits"})
                    else:
                        data, why = read_entry_ex(z, z.getinfo("AndroidManifest.xml"), entry_cap_mb())
                        if data is None and why != "over_cap":
                            blockers.append({
                                "code": "MANIFEST_UNREADABLE",
                                "message": f"AndroidManifest.xml is {skip_reason_text(why)}",
                                "fix_hint": "the entry is damaged; rebuild the APK"})
                        elif data is None:
                            blockers.append({
                                "code": "MANIFEST_OVER_CAP",
                                "message": (f"AndroidManifest.xml is above the "
                                            f"{entry_cap_mb()} MB entry cap; skipped"),
                                "fix_hint": "raise ANDROID_RE_MCP_MAX_ENTRY_MB to check it"})
                        else:
                            manifest_bytes = data
            except NotImplementedError as exc:
                blockers.append({"code": "APK_NOT_A_ZIP",
                                 "message": f"unsupported zip: {exc} (Android ignores the field)"})
            except zipfile.BadZipFile as exc:
                blockers.append({"code": "APK_NOT_A_ZIP", "message": f"bad zip: {exc}"})
        if manifest_bytes is not None:
            # A decoded tree's manifest is TEXT XML (apktool decodes it);
            # a built APK's manifest is binary AXML. Accept the world each
            # actually comes from: text XML (well-formed) or the AXML
            # magic for a decoded tree, AXML magic for a built APK. A
            # healthy apktool decode used to raise MANIFEST_UNPARSEABLE
            # because the text-XML manifest failed the binary-magic test.
            if smali_dir:
                if manifest_bytes[:4] in (b"\x03\x00\x08\x00", b"\x00\x00\x08\x00"):
                    stats["manifest_ok"] = True
                else:
                    try:
                        ET.fromstring(manifest_bytes)
                        stats["manifest_ok"] = True
                    except ET.ParseError as exc:
                        stats["manifest_ok"] = False
                        blockers.append({
                            "code": "MANIFEST_UNPARSEABLE",
                            "message": (f"AndroidManifest.xml is neither binary AXML "
                                        f"nor well-formed text XML: {exc}"),
                            "fix_hint": "check the decompile; manifest_parse can confirm"})
            else:
                stats["manifest_ok"] = manifest_bytes[:4] in (b"\x03\x00\x08\x00", b"\x00\x00\x08\x00")
                if not stats["manifest_ok"]:
                    blockers.append({"code": "MANIFEST_UNPARSEABLE",
                                     "message": "AndroidManifest.xml is not binary AXML",
                                     "fix_hint": "check the decompile; manifest_parse can confirm"})

        # 2b. APKEditor-style archive hostility (fake encryption, marker
        # paths, path aliases) — stdlib inspection, no jar, no aapt2
        if apk_path and Path(apk_path).is_file():
            struct = zipstruct.inspect(apk_path)
            if not struct["errors"]:
                if struct["fake_encryption"]["count"]:
                    warnings.append({
                        "code": "FAKE_ZIP_ENCRYPTION",
                        "message": f"{struct['fake_encryption']['count']} entries claim "
                                   "encryption but the data is plain — APKEditor-style "
                                   "fake encryption; naive readers and some tools refuse it",
                        "files": struct["fake_encryption"]["entries"][:6]})
                for anomaly in struct["anomalies"]:
                    warnings.append({"code": anomaly["code"],
                                     "message": anomaly["evidence"],
                                     "files": anomaly["entries"][:6]})

        # 2c. 16 KB page size (GAP-23): a 64-bit library loads on a 16 KB-page device only when every PT_LOAD
        # is 16 KB-aligned and, if it is stored uncompressed, its data starts on a 16 KB boundary in the zip
        if apk_path and Path(apk_path).is_file():
            try:
                with open_apk(apk_path) as z:
                    alignment = native_lib_alignment(z)
                    elf_4k = []
                    for row in alignment["libraries"]:
                        if row.get("exempt"):
                            continue
                        data = _read_entry(z, z.getinfo(row["entry"]), entry_cap_mb())
                        try:
                            facts = checksec_data(row["entry"], data)["page_size"] if data else None
                        except ValueError:
                            facts = None
                        row["page_size_16k"] = facts.get("page_size_16k") if facts else None
                        if facts and facts.get("page_size_16k") is False:
                            elf_4k.append(row["entry"])
            except (OSError, zipfile.BadZipFile) as exc:
                alignment, elf_4k = {"note": f"native libraries not read: {exc}"}, []
            stats["native_16k"] = alignment
            if alignment.get("misaligned_16k"):
                warnings.append({"code": "SO_ZIP_OFFSET_NOT_16K",
                                 "message": f"{len(alignment['misaligned_16k'])} stored 64-bit native libraries do "
                                            "not start on a 16 KB boundary in the zip; a 16 KB-page device cannot "
                                            "map them from the APK",
                                 "files": alignment["misaligned_16k"][:6],
                                 "fix_hint": "zipalign -P 16 -f 4 (build-tools 35.0.0 or newer), then re-sign"})
            if elf_4k:
                warnings.append({"code": "SO_ELF_NOT_16K",
                                 "message": f"{len(elf_4k)} 64-bit native libraries have PT_LOAD segments aligned "
                                            "below 16 KB and will not load on a 16 KB-page device",
                                 "files": elf_4k[:6],
                                 "fix_hint": "relink with -Wl,-z,max-page-size=16384 (NDK r28+ does this by default)"})

        # 3. resources: aapt2 compile check when a res/ dir exists and aapt2 is available
        res_dir = base / "res"
        aapt2 = self._find_aapt2()
        if smali_dir and res_dir.is_dir():
            proc = None
            if aapt2:
                try:
                    proc = subprocess.run(
                        [aapt2, "compile", "--dir", str(res_dir), "-o", os.devnull],
                        stdin=subprocess.DEVNULL,
                        capture_output=True, text=True, errors="replace", timeout=300)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    warnings.append({"code": "RESOURCES_NOT_CHECKED",
                                     "message": f"aapt2 compile did not finish: {exc}"[:300],
                                     "fix_hint": "apktool b runs the same compile during the rebuild"})
            if proc is not None:
                stats["resources_ok"] = proc.returncode == 0
                if proc.returncode != 0:
                    blockers.append({"code": "RESOURCES_COMPILE_FAILED",
                                     "message": (proc.stderr or proc.stdout).strip()[:800],
                                     "fix_hint": "fix the res errors above, or rebuild with apktool b"})
            elif not aapt2:
                warnings.append({"code": "AAPT2_MISSING",
                                 "message": "aapt2 not found — resource compile check skipped",
                                 "fix_hint": "install Android build-tools and put aapt2 on PATH"})

        # 4. dex sanity: for a built APK the classes*.dex entries are
        # checked (magic always, dexfile-cli when available); for a
        # decoded tree apktool produces smali*/ directories with .smali
        # sources, so THAT is what gets counted — the old
        # `smali_classes*.dex` glob never matched anything and the stage
        # read as a pass with zero files checked.
        jar = tools_dir() / "dexfile-cli.jar"
        java = find_cli("java")
        dex_ok = None
        if smali_dir:
            smali_dirs = [d for d in sorted(base.glob("smali*")) if d.is_dir()]
            smali_files = [p for d in smali_dirs for p in sorted(d.rglob("*.smali"))]
            stats["smali_files_checked"] = len(smali_files)
            if not smali_dirs:
                warnings.append({
                    "code": "NO_SMALI_DIRS",
                    "message": ("no smali/ or smali_classes*/ directories in the decompile "
                                "(resources-only decode?) — the dex stage checked nothing"),
                    "fix_hint": "re-run apk_decompile without mode=resources"})
            elif not smali_files:
                blockers.append({
                    "code": "SMALI_EMPTY",
                    "message": "smali directories exist but contain no .smali files",
                    "fix_hint": "check the decompile; an empty smali tree cannot rebuild"})
            else:
                dex_ok = True
        elif apk_path and Path(apk_path).is_file():
            dex_names: list[str] = []
            checked = 0
            failures: list[dict] = []
            unread: list[str] = []  # only over-cap skips (corrupt/encrypted dex are failures)
            try:
                with open_apk(apk_path) as z, tempfile.TemporaryDirectory(
                        dir=scratch_dir("build-check")) as scratch:
                    cap = entry_cap_mb()
                    dex_names = [n for n in z.namelist() if re.fullmatch(r"classes\d*\.dex", n)]
                    for name in dex_names:
                        data, why = read_entry_ex(z, z.getinfo(name), cap)
                        if data is None:
                            if why == "over_cap":
                                unread.append(f"{name}: {skip_reason_text(why, cap)}")
                            else:
                                failures.append({"file": name, "error": skip_reason_text(why, cap)})
                            continue
                        checked += 1
                        # cheap magic check first: a non-dex blob must fail
                        # even without the jar
                        if data[:4] != b"dex\n":
                            failures.append({"file": name,
                                             "error": "no dex magic (file does not start with 'dex\\n')"})
                            continue
                        if jar.is_file() and java:
                            dex_file = Path(scratch) / name
                            dex_file.write_bytes(data)
                            r = self._run_dex_info(jar, java, str(dex_file))
                            dex_file.unlink(missing_ok=True)
                            if r.get("status") != "ok":
                                failures.append({"file": name, "error": r.get("error", "")[:200]})
            except NotImplementedError as exc:
                # CPython refuses a tampered "version needed to extract";
                # Android ignores the field. Surface it, don't crash.
                blockers.append({"code": "APK_NOT_A_ZIP",
                                 "message": f"unsupported zip: {exc} (Android "
                                            "ignores the field)"})
            except zipfile.BadZipFile:
                pass

            stats["dex_files_checked"] = checked
            if unread:
                warnings.append({"code": "DEX_NOT_CHECKED",
                                 "message": f"{len(unread)} dex entries were not read, so they were not checked",
                                 "files": unread[:10],
                                 "fix_hint": "raise ANDROID_RE_MCP_MAX_ENTRY_MB if they are over the entry cap"})
            if not dex_names:
                warnings.append({
                    "code": "NO_DEX_ENTRIES",
                    "message": ("no classes*.dex entries in the archive — the dex stage "
                                "checked nothing (split APK or resources-only artifact?)")})
            elif checked or failures:
                # Every dex must have been read and passed; an unreadable dex beside a
                # good one is still a broken build, and an over-cap skip is unproven.
                dex_ok = False if (failures or unread) else True
                if failures:
                    blockers.append({"code": "DEX_UNREADABLE", "message": json.dumps(failures)[:800],
                                     "fix_hint": "re-extract the APK or inspect entries with zip_test; "
                                                 "corrupt/encrypted/non-dex entries cannot load"})
                if checked and not (jar.is_file() and java):
                    warnings.append({"code": "DEXFILE_CLI_MISSING",
                                     "message": "dexfile-cli.jar/java not available — "
                                                "only the magic check ran",
                                     "fix_hint": "run android-re-mcp --setup"})
        if dex_ok is not None:
            stats["dex_ok"] = dex_ok

        ok = not blockers
        return {"status": "ok", "tool": "apk_build_check",
                "output": {"ok": ok, "blockers": blockers, "warnings": warnings, "stats": stats}}

    @staticmethod
    def _find_aapt2() -> str | None:
        found = find_cli("aapt2")
        if found:
            return found
        # standard SDK layout: $ANDROID_HOME/build-tools/<ver>/aapt2
        sdk_roots = [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT"),
                     str(Path.home() / "Android" / "Sdk")]
        for root in sdk_roots:
            if not root:
                continue
            candidates = sorted(Path(root).glob("build-tools/*/aapt2"), reverse=True)
            if candidates:
                return str(candidates[0])
        return None

    @staticmethod
    def _run_dex_info(jar: str, java: str, dex_path: str) -> dict:
        try:
            proc = subprocess.run([java, "-jar", jar, "info", dex_path],
                       stdin=subprocess.DEVNULL,
                                  capture_output=True, text=True, errors="replace", timeout=300)
            parsed = json.loads(proc.stdout) if proc.stdout.strip() else {}
            if proc.returncode == 0:
                return {"status": "ok"}
            return {"status": "error", "error": str(parsed.get("error", proc.stderr or ""))}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "error": str(exc)}

    # ── resource tools (androguard ARSC) ──────────────────────────────────

    @staticmethod
    def _arsc(apk_path: str):
        """Parse resources.arsc via androguard, with its logging silenced."""
        from androguard.core.axml import ARSCParser

        with open_apk(apk_path) as z:
            data, why = read_entry_ex(z, z.getinfo("resources.arsc"), entry_cap_mb())
            if data is None and why != "over_cap":
                raise ValueError(f"resources.arsc is {skip_reason_text(why)}")
            if data is None:
                raise PayloadTooLarge(
                    f"resources.arsc is above the {entry_cap_mb()} MB entry cap "
                    f"(raise ANDROID_RE_MCP_MAX_ENTRY_MB, or set it to 0 to disable)")
            return ARSCParser(data)

    @staticmethod
    def _quiet_androguard():
        """Context manager that silences androguard's chatter.

        androguard 4.x logs through loguru, not the stdlib logging module —
        stdlib levels never touch it. loguru.disable() by module name is
        the only reliable mute.
        """
        import contextlib

        @contextlib.contextmanager
        def _quiet():
            from loguru import logger as loguru_logger
            loguru_logger.disable("androguard")
            try:
                yield
            finally:
                loguru_logger.enable("androguard")

        return _quiet()

    def resource_table_list(self, args: dict) -> dict:
        """[TOOL] Structured resources.arsc view via aapt2 dump resources."""
        apk_path = args.get("apk_path", "")
        type_name = args.get("type_name")
        package = args.get("package")
        limit = _coerce_int(args.get("limit"), 200, lo=1, hi=2000)
        if not Path(apk_path).is_file():
            return {"status": "error", "tool": "resource_table_list",
                    "error": f"apk_path '{apk_path}' not found"}
        aapt2 = self._find_aapt2()
        if not aapt2:
            return {"status": "missing_tool", "tool": "resource_table_list",
                    "error": "aapt2 not found — the table view needs Android build-tools",
                    "hint": "install build-tools and put aapt2 on PATH, or ANDROID_HOME/Android/Sdk "
                            "with build-tools/<ver>/aapt2"}
        try:
            proc = subprocess.run([aapt2, "dump", "resources", apk_path],
                       stdin=subprocess.DEVNULL,
                                  capture_output=True, text=True, errors="replace", timeout=300)
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "resource_table_list",
                    "error": "aapt2 dump resources timed out after 300s"}
        if proc.returncode != 0:
            return {"status": "error", "tool": "resource_table_list",
                    "error": (proc.stderr or proc.stdout).strip()[:800]}

        packages: list[dict] = []
        cur_pkg: dict | None = None
        cur_type: dict | None = None
        for line in proc.stdout.splitlines():
            pkg_m = re.match(r"\s*Package name=([^ ]+) id=", line)
            if pkg_m:
                cur_pkg = {"name": pkg_m.group(1), "types": []}
                packages.append(cur_pkg)
                continue
            type_m = re.match(r"\s+type (\S+) id=([0-9a-fA-F]+) entryCount=(\d+)", line)
            if type_m and cur_pkg:
                cur_type = {"name": type_m.group(1), "id": f"0x{type_m.group(2)}",
                            "entry_count": int(type_m.group(3)), "entries": [],
                            "truncated": False}
                cur_pkg["types"].append(cur_type)
                continue
            entry_m = re.match(r"\s+resource 0x([0-9a-f]+) (\S+)", line)
            if entry_m and cur_type is not None:
                # type_name filters: types outside the filter are excluded
                # from the output entirely (they used to be kept as empty
                # husks and flagged truncated — a lie about what was seen)
                if type_name and cur_type["name"] != type_name:
                    continue
                if cur_type["entry_count"] <= limit or \
                        len(cur_type["entries"]) < limit:
                    cur_type["entries"].append({"id": f"0x{entry_m.group(1)}",
                                                "name": entry_m.group(2)})
        if package:
            packages = [p for p in packages if p["name"] == package]
        if type_name:
            # the header lines of non-matching types were collected before
            # the filter could act — drop the husks here
            for pkg in packages:
                pkg["types"] = [t for t in pkg["types"] if t["name"] == type_name]
        for pkg in packages:
            for t in pkg["types"]:
                if len(t["entries"]) < t["entry_count"]:
                    t["truncated"] = True
        return {"status": "ok", "tool": "resource_table_list",
                "output": {"apk": apk_path, "packages": packages,
                           "limit": limit}}

    def resource_read(self, args: dict) -> dict:
        """[TOOL] Resolve concrete resource variants (ids or type/name refs)."""
        apk_path = args.get("apk_path", "")
        ids = args.get("ids") or []
        # resolve_depth 0 is meaningful ("do not follow refs") — the old
        # `int(args.get("resolve_depth", 1) or 1)` turned an explicit 0
        # into the default 1
        depth = _coerce_int(args.get("resolve_depth"), 1, lo=0, hi=5)
        if not Path(apk_path).is_file():
            return {"status": "error", "tool": "resource_read",
                    "error": f"apk_path '{apk_path}' not found"}
        if not ids or not isinstance(ids, list):
            return {"status": "error", "tool": "resource_read",
                    "error": "ids must be a non-empty list (e.g. ['0x7f13010b', 'string/app_name'])"}
        try:
            with self._quiet_androguard():
                p = self._arsc(apk_path)
                packages = p.get_packages_names()
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "resource_read",
                    "error": f"resources.arsc parse failed: {exc}"}

        package = packages[0] if packages else None

        results = []
        for spec in ids[:_MAX_RESOURCE_IDS]:
            with self._quiet_androguard():
                rid = self._resolve_rid(p, package, str(spec))
            if rid is None:
                results.append({"query": spec, "ok": False, "error": "resource not found"})
                continue
            variants = []
            try:
                with self._quiet_androguard():
                    configs = p.get_resolved_res_configs(rid)
                    for config, value in configs[:_MAX_VARIANTS]:
                        variants.append({"config": self._config_name(config),
                                         "value": self._coerce_value(value)})
                # An id the table does not hold resolves to no configs at all.
                # Reporting ok with an empty variants list made a typo'd id look
                # like a real resource that simply has no values.
                if not configs:
                    results.append({"query": spec, "ok": False, "id": f"0x{rid:08x}",
                                    "error": "no resource with this id in the table"})
                    continue
            except Exception as exc:  # noqa: BLE001
                results.append({"query": spec, "ok": False,
                                "id": f"0x{rid:08x}", "error": f"resolve failed: {exc}"})
                continue
            # resolve_depth: follow @type/name chains recursively (bounded
            # by depth and cycle-guarded — depth used to gate a single
            # level only, whatever it was set to)
            follow: list[dict] = []
            seen: set[int] = {rid}
            for v in variants[:20]:
                val = v["value"]
                if depth > 0 and isinstance(val, str) and val.startswith("@") and "/" in val:
                    self._follow_ref(p, package, val, depth, seen, follow)
            entry = {"query": spec, "ok": True, "id": f"0x{rid:08x}",
                     "variants": variants, "references": follow[:depth * 4]}
            if len(configs) > len(variants):
                entry["variants_total"] = len(configs)
                entry["truncated"] = True
            results.append(entry)
        output: dict = {"apk": apk_path, "results": results}
        if len(ids) > _MAX_RESOURCE_IDS:
            output["truncated"] = True
            output["not_read"] = [str(spec) for spec in ids[_MAX_RESOURCE_IDS:]][:100]
            output["hint"] = f"one call reads {_MAX_RESOURCE_IDS} ids; pass the rest in another call"
        return {"status": "ok", "tool": "resource_read", "output": output}

    def _follow_ref(self, p, package: str | None, val: str, depth: int,
                    seen: set[int], follow: list[dict]) -> None:
        """Recursively resolve one @type/name reference (F-09)."""
        if depth <= 0 or len(follow) >= depth * 4:
            return
        ref = val.lstrip("@").split("/", 1)
        if len(ref) != 2:
            return
        rtype, key = ref
        try:
            with self._quiet_androguard():
                inner_rid = p.get_res_id_by_key(package, rtype, key)
                if not inner_rid or inner_rid in seen:
                    return
                seen.add(inner_rid)
                inner = [{"config": self._config_name(c2), "value": self._coerce_value(v2)}
                         for c2, v2 in p.get_resolved_res_configs(inner_rid)[:10]]
        except Exception:  # noqa: BLE001
            return
        entry: dict = {"ref": val, "id": f"0x{inner_rid:08x}", "variants": inner}
        follow.append(entry)
        for v2 in inner:
            val2 = v2["value"]
            if isinstance(val2, str) and val2.startswith("@") and "/" in val2:
                self._follow_ref(p, package, val2, depth - 1, seen, follow)

    @staticmethod
    def _resolve_rid(p, package: str | None, spec: str) -> int | None:
        # A reference is written "@string/app_name" wherever it appears in XML,
        # and resource_xref accepts that spelling: strip the "@" here too rather
        # than refusing the form the app's own manifest uses.
        spec = spec.strip().lstrip("@")
        if spec.lower().startswith("0x"):
            try:
                return int(spec, 16)
            except ValueError:
                return None
        if "/" in spec:
            rtype, key = spec.split("/", 1)
            try:
                return p.get_res_id_by_key(package, rtype, key)
            except Exception:  # noqa: BLE001
                return None
        return None

    @staticmethod
    def _config_name(config) -> str:
        text = str(config)
        m = re.search(r"'([^']*)'", text)
        return m.group(1) if m else text

    @staticmethod
    def _coerce_value(value) -> str:
        if value is None:
            return "null"
        if isinstance(value, bytes):
            return f"<{len(value)} bytes>"
        return str(value)[:400]

    def resource_xref(self, args: dict) -> dict:
        """[TOOL] Find a resource id's uses across a decompiled tree (hex grep)."""
        apk_path = args.get("apk_path", "")
        resource_id = str(args.get("resource_id", "")).strip()
        smali_dir = args.get("smali_dir", "")
        if not resource_id:
            return {"status": "error", "tool": "resource_xref",
                    "error": "resource_id required (e.g. '0x7f13010b' or 'string/app_name')"}
        rid = None
        if resource_id.lower().startswith("0x"):
            try:
                rid = int(resource_id, 16)
            except ValueError:
                return {"status": "error", "tool": "resource_xref",
                        "error": f"bad hex id '{resource_id}'"}
        else:
            if not Path(apk_path).is_file():
                return {"status": "error", "tool": "resource_xref",
                        "error": "name-form resource_id needs apk_path to resolve"}
            try:
                with self._quiet_androguard():
                    p = self._arsc(apk_path)
                    packages = p.get_packages_names()
                    rtype, _, key = resource_id.replace("@", "").partition("/")
                    if not key:
                        return {"status": "error", "tool": "resource_xref",
                                "error": "name form must be 'type/name' (e.g. 'string/app_name')"}
                    rid = p.get_res_id_by_key(packages[0] if packages else None, rtype, key)
            except Exception as exc:  # noqa: BLE001
                return {"status": "error", "tool": "resource_xref",
                        "error": f"arsc resolve failed: {exc}"}
            if not rid:
                return {"status": "error", "tool": "resource_xref",
                        "error": f"resource '{resource_id}' not found"}
        if not smali_dir or not Path(smali_dir).is_dir():
            return {"status": "error", "tool": "resource_xref",
                    "error": "smali_dir (an apktool decompile) is required for the grep — "
                             "run apk_decompile first"}

        hex_full = f"0x{rid:08x}"
        # smali writes a framework id without its leading zero (0x1080000)
        use = re.compile(rf"(?<![0-9a-f])(?:0x0*{rid:x}|{rid:08x})(?![0-9a-f])")
        matches = []
        base = Path(smali_dir)
        hit_cap = False
        for path in sorted(base.rglob("*")):
            if path.suffix not in (".smali", ".xml") or not path.is_file():
                continue
            try:
                for lineno, line in enumerate(
                        path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                    if use.search(line.lower()):
                        matches.append({"file": str(path.relative_to(base)), "line": lineno,
                                        "snippet": line.strip()[:240]})
                        if len(matches) >= _XREF_MATCH_CAP:
                            hit_cap = True
                            break
            except OSError:
                continue
            if hit_cap:
                break
        shown, info = cap_items(matches, "narrow with a more specific resource id")
        out = {"resource_id": hex_full, "smali_dir": smali_dir,
               "total": info["total"], "matches": shown}
        if hit_cap:
            # the walk stopped at the cap: the total is a lower bound, and
            # pretending it is exact hid real uses (F-09)
            out["total_is_lower_bound"] = True
            out["note"] = (f"stopped at the {_XREF_MATCH_CAP}-match cap; the real "
                           "total is larger — narrow with a more specific id or a "
                           "smaller smali_dir")
        if info["truncated"]:
            out["truncated"] = True
            out["hint"] = info["hint"]
        return {"status": "ok", "tool": "resource_xref", "output": out}

    # ── plumbing ──────────────────────────────────────────────────────────

    @staticmethod
    def _default_dir(input_path: str, suffix: str) -> str:
        return str(data_dir() / "apkops" / artifact_key(input_path, suffix))
