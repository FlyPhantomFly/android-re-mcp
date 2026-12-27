"""
handlers/findings.py — structured per-target findings store and report exports.

Tools: findings_add, findings_list, findings_update, findings_report

Notes live under <data dir>/targets/<package>/findings.json (per-target, atomic
writes). Exports: native JSON, SARIF 2.1.0 (with the OWASP MASVS taxonomy),
CycloneDX 1.6, and Markdown.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from android_re_mcp import __version__
from android_re_mcp.handlers.mas_standards import (
    MASVS_CONTROLS,
    MASVS_SARIF_TAXONOMY_GUID,
    MASVS_VERSION,
)
from android_re_mcp.paths import data_dir

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*(:[A-Za-z0-9_.]{1,64})?")
_MASVS_ID = re.compile(r"^MASVS-(?:STORAGE|CRYPTO|AUTH|NETWORK|PLATFORM|CODE|RESILIENCE|PRIVACY)(?:-\d+)?$")
_MASWE_ID = re.compile(r"^MASWE-\d{4}$")
_MASTG_ID = re.compile(r"^MASTG-[A-Z]+-\d{4}$")
_EVIDENCE_KEYS = ("tool", "artifact", "artifact_sha256", "location", "snippet", "provenance")
_PROVENANCE = ("static_observed", "device_observed", "inferred", "unknown")
_SEVERITIES = ("info", "low", "medium", "high", "critical")
_CONFIDENCES = ("low", "medium", "high")
_STATUSES = ("lead", "confirmed", "dismissed")
_FORMATS = ("json", "sarif", "markdown", "cyclonedx")
_REPORT_SUFFIXES = (".json", ".sarif", ".md")

_LOCK = threading.Lock()
_MAX_EVIDENCE = 25
_MAX_LIST = 100
_MAX_TEXT = 12_000

# An analyst's judgement of a finding. findings_update setting any of these
# marks the finding triaged; findings_add with preserve_triage then leaves
# them alone when it re-observes that finding.
_TRIAGE_FIELDS = ("status", "severity", "confidence", "description",
                  "impact", "recommendation")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _error(tool: str, message: str) -> dict:
    return {"status": "error", "tool": tool, "error": message}


def _store_path(package: str) -> Path:
    if not isinstance(package, str) or not package or len(package) > 200 or not _NAME.fullmatch(package):
        raise ValueError("package must be an Android package name such as com.example.app")
    base = (data_dir() / "targets").resolve()
    path = (base / package.replace(":", "@") / "findings.json").resolve()
    if base not in path.parents:
        raise ValueError("package resolves outside the notes folder")
    return path


@contextmanager
def _store_lock(path: Path) -> Iterator[None]:
    """Hold the store's lock: this process's threads, and every other process sharing the data folder.

    Two servers on one data folder (two MCP clients) used to interleave their read-modify-write, and
    each write dropped what the other had added since its read: 4 processes adding 25 findings each kept
    27 to 51 of the 100."""
    with _LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path.with_name(".findings.lock"), "a+b") as handle:
            if os.name == "nt":
                import msvcrt

                handle.seek(0)
                while True:
                    try:
                        msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
                        break
                    except OSError:  # LK_LOCK gives up after ten seconds; keep waiting
                        continue
                try:
                    yield
                finally:
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _read_store(path: Path, package: str) -> dict:
    if not path.exists():
        return {"schema": 1, "package": package, "updated_at": None, "findings": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"findings store is unreadable: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError("findings store has an unexpected shape")
    data.setdefault("schema", 1)
    data["package"] = package
    return data


def _write_store(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".findings-", suffix=".json", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=False)
            fh.write("\n")
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _text(value: Any, name: str, *, required: bool = False, limit: int = _MAX_TEXT) -> str | None:
    if value is None:
        if required:
            raise ValueError(f"'{name}' is required")
        return None
    if not isinstance(value, str):
        raise ValueError(f"'{name}' must be a string")
    if required and not value.strip():
        raise ValueError(f"'{name}' must be a non-empty string")
    if len(value) > limit:
        raise ValueError(f"'{name}' is too long (limit {limit} characters)")
    if "\x00" in value:
        raise ValueError(f"'{name}' contains a NUL byte")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"'{name}' contains unpaired surrogate characters (not valid UTF-8)") from exc
    return value


def _id_list(value: Any, name: str, pattern: re.Pattern[str]) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > _MAX_LIST:
        raise ValueError(f"'{name}' must be an array of at most {_MAX_LIST} strings")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not pattern.fullmatch(item):
            raise ValueError(f"'{name}' contains an invalid id: {item!r}")
        if item not in out:
            out.append(item)
    return out


def _enum(value: Any, name: str, allowed: tuple[str, ...], default: str) -> str:
    if value is None:
        return default
    if not isinstance(value, str) or value not in allowed:
        raise ValueError(f"'{name}' must be one of: {', '.join(allowed)}")
    return value


def _evidence(value: Any) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > _MAX_EVIDENCE:
        raise ValueError(f"'evidence' must be an array of at most {_MAX_EVIDENCE} objects")
    out: list[dict] = []
    for item in value:
        if not isinstance(item, dict):
            raise ValueError("each evidence item must be an object")
        entry: dict[str, str] = {}
        for key in _EVIDENCE_KEYS:
            if key not in item or item[key] is None:
                continue
            if not isinstance(item[key], str):
                raise ValueError(f"evidence.{key} must be a string")
            if key == "provenance":
                if item[key] not in _PROVENANCE:
                    raise ValueError("evidence.provenance must be one of: " + ", ".join(_PROVENANCE))
                entry[key] = item[key]
            else:
                if len(item[key]) > 4000:
                    raise ValueError(f"evidence.{key} is too long")
                try:
                    item[key].encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise ValueError(f"evidence.{key} contains unpaired surrogate characters") from exc
                entry[key] = item[key]
        if entry:
            out.append(entry)
    return out


def compute_fingerprint(package: str, finding: dict) -> str:
    """Stable dedupe fingerprint for one finding in a package.

    Identity is package + normalized title + control/weakness/test IDs; the
    caller keeps target-specific identity in the title (component name, URL,
    masked secret value, library name) so distinct targets stay separate while
    re-adding the same finding with extra evidence merges into one record.
    """
    basis = {
        "package": package,
        "title": " ".join(str(finding.get("title", "")).lower().split()),
        "masvs": sorted(finding.get("masvs", [])),
        "maswe": sorted(finding.get("maswe", [])),
        "mastg_tests": sorted(finding.get("mastg_tests", [])),
    }
    return hashlib.sha256(json.dumps(basis, sort_keys=True).encode("utf-8")).hexdigest()


def normalize_finding(package: str, args: dict, *, existing: dict | None = None) -> dict:
    """Validate/normalize finding fields from args; merges onto existing when given."""
    base = dict(existing or {})
    title = _text(args.get("title"), "title", required=existing is None, limit=300) \
        if "title" in args or existing is None else base.get("title")
    if existing is None:
        title = (title or "").strip()
    masvs = _id_list(args.get("masvs"), "masvs", _MASVS_ID) if "masvs" in args else base.get("masvs", [])
    maswe = _id_list(args.get("maswe"), "maswe", _MASWE_ID) if "maswe" in args else base.get("maswe", [])
    mastg = (_id_list(args.get("mastg_tests"), "mastg_tests", _MASTG_ID)
             if "mastg_tests" in args else base.get("mastg_tests", []))
    severity = (_enum(args.get("severity"), "severity", _SEVERITIES, "medium")
                if "severity" in args else base.get("severity", "medium"))
    confidence = (_enum(args.get("confidence"), "confidence", _CONFIDENCES, "medium")
                  if "confidence" in args else base.get("confidence", "medium"))
    status = (_enum(args.get("status"), "status", _STATUSES, "lead")
              if "status" in args else base.get("status", "lead"))
    description = (_text(args.get("description"), "description")
                   if "description" in args else base.get("description"))
    impact = _text(args.get("impact"), "impact") if "impact" in args else base.get("impact")
    recommendation = (_text(args.get("recommendation"), "recommendation")
                      if "recommendation" in args else base.get("recommendation"))
    evidence = list(base.get("evidence", []))
    if "evidence" in args:
        for entry in _evidence(args.get("evidence")):
            if entry not in evidence:
                evidence.append(entry)
    if len(evidence) > _MAX_EVIDENCE:
        evidence = evidence[:_MAX_EVIDENCE]
    finding = {
        "finding_id": base.get("finding_id"),
        "fingerprint": base.get("fingerprint"),
        "rule_id": base.get("rule_id"),
        "title": title,
        "description": description,
        "impact": impact,
        "recommendation": recommendation,
        "masvs": masvs or base.get("masvs", []),
        "maswe": maswe or base.get("maswe", []),
        "mastg_tests": mastg or base.get("mastg_tests", []),
        "severity": severity,
        "confidence": confidence,
        "status": status,
        "evidence": evidence,
        # Set by findings_update: an analyst has judged this finding, so an
        # automated re-record must not overwrite that judgement.
        "triaged": bool(base.get("triaged", False)),
        "created_at": base.get("created_at"),
        "updated_at": base.get("updated_at"),
    }
    finding["masvs"] = masvs
    finding["maswe"] = maswe
    finding["mastg_tests"] = mastg
    finding["fingerprint"] = compute_fingerprint(package, finding)
    finding["finding_id"] = base.get("finding_id") or ("F-" + finding["fingerprint"][:12])
    finding["rule_id"] = base.get("rule_id") or ("armcp-" + finding["fingerprint"][:12])
    return finding


def _evidence_dropped(before: list, after: list, args: dict) -> int:
    """How many new evidence entries from *args* the merge left out (the cap is _MAX_EVIDENCE)."""
    if "evidence" not in args:
        return 0
    wanted: list = []
    for entry in _evidence(args["evidence"]):
        if entry not in before and entry not in wanted:
            wanted.append(entry)
    return sum(1 for entry in wanted if entry not in after)


def _with_dropped(output: dict, dropped: int) -> dict:
    if dropped:
        output["evidence_dropped"] = dropped
        output["hint"] = (f"{dropped} new evidence entr{'y was' if dropped == 1 else 'ies were'} not stored: "
                          f"a finding keeps at most {_MAX_EVIDENCE}; record the rest in another finding")
    return output


def _new_finding(package: str, args: dict) -> dict:
    finding = normalize_finding(package, args)
    now = _now()
    finding["created_at"] = now
    finding["updated_at"] = now
    return finding


def _counts(findings: list[dict]) -> dict:
    by_status: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    by_masvs: dict[str, int] = {}
    by_maswe: dict[str, int] = {}
    for f in findings:
        st = f.get("status", "lead")
        by_status[st] = by_status.get(st, 0) + 1
        sev = f.get("severity", "medium")
        by_severity[sev] = by_severity.get(sev, 0) + 1
        for m in f.get("masvs", []) or []:
            by_masvs[m] = by_masvs.get(m, 0) + 1
        for m in f.get("maswe", []) or []:
            by_maswe[m] = by_maswe.get(m, 0) + 1
    return {
        "total": len(findings),
        "by_status": dict(sorted(by_status.items())),
        "by_severity": dict(sorted(by_severity.items())),
        "by_masvs": dict(sorted(by_masvs.items())),
        "by_maswe": dict(sorted(by_maswe.items())),
    }


def _masked_text(value: Any) -> str:
    text = "" if value is None else str(value)
    return text[:2000]


def _sarif_report(package: str, findings: list[dict]) -> dict:
    rules: dict[str, dict] = {}
    results: list[dict] = []
    for finding in findings:
        rule_id = finding.get("rule_id") or ("armcp-" + str(finding.get("fingerprint", ""))[:12])
        tags = sorted(set((finding.get("masvs") or []) + (finding.get("maswe") or [])))
        rules.setdefault(rule_id, {
            "id": rule_id,
            "name": finding.get("title", rule_id),
            "shortDescription": {"text": finding.get("title", rule_id)},
            "fullDescription": {"text": finding.get("description") or finding.get("title", "")},
            "help": {"text": finding.get("recommendation") or ""},
            "properties": {
                "tags": tags,
                "masvs": finding.get("masvs") or [],
                "maswe": finding.get("maswe") or [],
                "mastg_tests": finding.get("mastg_tests") or [],
            },
        })
        severity = finding.get("severity", "medium")
        level = {"critical": "error", "high": "error", "medium": "warning",
                 "low": "note", "info": "note"}.get(severity, "warning")
        locations = []
        for evidence in finding.get("evidence") or []:
            if not isinstance(evidence, dict):
                continue
            loc = evidence.get("location") or evidence.get("artifact")
            if not loc:
                continue
            entry: dict[str, Any] = {
                "logicalLocations": [{"fullyQualifiedName": loc}],
            }
            if evidence.get("artifact"):
                entry["physicalLocation"] = {
                    "artifactLocation": {"uri": quote(str(evidence["artifact"]), safe="/:")},
                }
            locations.append(entry)
            break
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": _masked_text(finding.get("title", ""))},
            "partialFingerprints": {"android-re-mcp/v1": finding.get("fingerprint", "")},
            "properties": {
                "status": finding.get("status", "lead"),
                "confidence": finding.get("confidence", "medium"),
                "masvs": finding.get("masvs") or [],
                "maswe": finding.get("maswe") or [],
                "mastg_tests": finding.get("mastg_tests") or [],
                "finding_id": finding.get("finding_id"),
                "evidence": finding.get("evidence") or [],
            },
        }
        if locations:
            result["locations"] = locations
        results.append(result)
    taxa = [
        {
            "id": control_id,
            "name": control_id,
            "shortDescription": {"text": statement},
        }
        for control_id, _category, statement in MASVS_CONTROLS
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0-rtm.5.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "android-re-mcp",
                    "version": __version__,
                    "informationUri": "https://github.com/FlyPhantomFly/android-re-mcp",
                    "rules": list(rules.values()),
                }
            },
            "taxonomies": [{
                "name": "OWASP MASVS",
                "version": MASVS_VERSION,
                "guid": MASVS_SARIF_TAXONOMY_GUID,
                "isComprehensive": True,
                "taxa": taxa,
            }],
            "results": results,
        }],
    }


def _cyclonedx_report(package: str, findings: list[dict]) -> dict:
    requirements = [
        {
            "bom-ref": control_id,
            "identifier": control_id,
            "title": statement,
            "parent": category,
        }
        for control_id, category, statement in MASVS_CONTROLS
    ]
    vulnerabilities = []
    for finding in findings:
        severity = finding.get("severity", "medium")
        props = [
            {"name": "android-re-mcp:status", "value": finding.get("status", "lead")},
            {"name": "android-re-mcp:confidence", "value": finding.get("confidence", "medium")},
            {"name": "android-re-mcp:finding_id", "value": str(finding.get("finding_id", ""))},
        ]
        if finding.get("masvs"):
            props.append({"name": "android-re-mcp:masvs", "value": ",".join(finding["masvs"])})
        if finding.get("maswe"):
            props.append({"name": "android-re-mcp:maswe", "value": ",".join(finding["maswe"])})
        if finding.get("mastg_tests"):
            props.append({"name": "android-re-mcp:mastg_tests", "value": ",".join(finding["mastg_tests"])})
        vulnerabilities.append({
            "bom-ref": finding.get("finding_id") or finding.get("fingerprint"),
            "id": finding.get("rule_id") or finding.get("finding_id") or "finding",
            "source": {"name": "android-re-mcp"},
            "ratings": [{"severity": severity, "method": "other"}],
            "description": _masked_text(finding.get("description") or finding.get("title", "")),
            "recommendation": _masked_text(finding.get("recommendation") or ""),
            "affects": [{"ref": package}],
            "properties": props,
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": _now(),
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "android-re-mcp",
                    "version": __version__,
                }]
            },
            "component": {
                "type": "application",
                "bom-ref": package,
                "name": package,
            },
        },
        "definitions": {
            "standards": [{
                "bom-ref": "OWASP-MASVS",
                "name": "OWASP Mobile Application Security Verification Standard (MASVS)",
                "version": MASVS_VERSION,
                "requirements": requirements,
            }]
        },
        "vulnerabilities": vulnerabilities,
    }


def _markdown_report(package: str, findings: list[dict], counts: dict) -> str:
    lines = [
        f"# Findings report — {package}",
        "",
        f"Generated: {_now()}",
        "",
        "## Summary",
        "",
        f"- Total: {counts['total']}",
        f"- By status: {json.dumps(counts['by_status'], sort_keys=True)}",
        f"- By severity: {json.dumps(counts['by_severity'], sort_keys=True)}",
        f"- By MASVS control: {json.dumps(counts['by_masvs'], sort_keys=True)}",
        "",
    ]
    if not findings:
        lines.append("_No findings recorded._")
        return "\n".join(lines) + "\n"
    lines += ["## Findings", ""]
    for finding in findings:
        lines.append(f"### {finding.get('finding_id')} — {finding.get('title')}")
        lines.append("")
        lines.append(
            f"- Status: `{finding.get('status')}` | Severity: `{finding.get('severity')}` | "
            f"Confidence: `{finding.get('confidence')}`"
        )
        if finding.get("masvs") or finding.get("maswe") or finding.get("mastg_tests"):
            lines.append(
                f"- MASVS: {', '.join(finding.get('masvs') or []) or '-'} | "
                f"MASWE: {', '.join(finding.get('maswe') or []) or '-'} | "
                f"MASTG: {', '.join(finding.get('mastg_tests') or []) or '-'}"
            )
        if finding.get("description"):
            lines.append(f"- Description: {finding['description']}")
        if finding.get("impact"):
            lines.append(f"- Impact: {finding['impact']}")
        if finding.get("recommendation"):
            lines.append(f"- Recommendation: {finding['recommendation']}")
        for evidence in finding.get("evidence") or []:
            if not isinstance(evidence, dict):
                continue
            parts = [f"{k}={evidence[k]}" for k in _EVIDENCE_KEYS if evidence.get(k)]
            if parts:
                lines.append("- Evidence: " + "; ".join(parts))
        lines.append("")
    return "\n".join(lines) + "\n"


class FindingsHandler:
    """Structured per-target findings store and reports."""

    def findings_add(self, args: dict, *, preserve_triage: bool = False) -> dict:
        """Add or merge a finding.

        *preserve_triage* is for automated callers (vuln_sweep record=true):
        when the finding already exists and an analyst has judged it, the
        machine-derived fields are refreshed and the judgement is kept. It is
        deliberately a Python argument, not a tool argument — MCP callers add
        findings by hand, so there is nothing for them to preserve.
        """
        package = args.get("package", "")
        fields = {
            "title": args.get("title"),
            "masvs": args.get("masvs"),
            "maswe": args.get("maswe"),
            "mastg_tests": args.get("mastg_tests"),
            "severity": args.get("severity"),
            "confidence": args.get("confidence"),
            "status": args.get("status"),
            "description": args.get("description"),
            "impact": args.get("impact"),
            "recommendation": args.get("recommendation"),
            "evidence": args.get("evidence"),
        }
        fields = {k: v for k, v in fields.items() if v is not None}
        try:
            path = _store_path(package)
            with _store_lock(path):
                data = _read_store(path, package)
                candidate = _new_finding(package, fields)
                existing = next(
                    (f for f in data["findings"] if f.get("fingerprint") == candidate["fingerprint"]),
                    None,
                )
                dropped = 0
                if existing is not None:
                    if preserve_triage and existing.get("triaged"):
                        # A scanner re-observing a finding an analyst has already
                        # judged refreshes the machine-derived fields only: the
                        # analyst's status, severity, confidence and prose stay.
                        fields = {k: v for k, v in fields.items()
                                  if k not in _TRIAGE_FIELDS}
                    merged = normalize_finding(package, fields, existing=existing)
                    dropped = _evidence_dropped(existing.get("evidence", []), merged["evidence"], fields)
                    merged["created_at"] = existing.get("created_at") or _now()
                    merged["updated_at"] = _now()
                    existing.clear()
                    existing.update(merged)
                    duplicate = True
                    stored = existing
                else:
                    data["findings"].append(candidate)
                    stored = candidate
                    duplicate = False
                data["updated_at"] = _now()
                _write_store(path, data)
        except ValueError as exc:
            return _error("findings_add", str(exc))
        except OSError as exc:
            return _error("findings_add", f"cannot write findings store: {exc}")
        return {
            "status": "ok",
            "tool": "findings_add",
            "output": _with_dropped({
                "package": package,
                "finding_id": stored["finding_id"],
                "fingerprint": stored["fingerprint"],
                "duplicate": duplicate,
                "finding": stored,
            }, dropped),
        }

    def findings_list(self, args: dict) -> dict:
        package = args.get("package", "")
        status_filter = args.get("status")
        severity_filter = args.get("severity")
        limit = args.get("limit", 200)
        try:
            path = _store_path(package)
            if status_filter is not None and status_filter not in _STATUSES:
                raise ValueError("'status' must be one of: " + ", ".join(_STATUSES))
            if severity_filter is not None and severity_filter not in _SEVERITIES:
                raise ValueError("'severity' must be one of: " + ", ".join(_SEVERITIES))
            if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
                raise ValueError("'limit' must be an integer between 1 and 1000")
            with _LOCK:  # a read: writes land whole through os.replace
                data = _read_store(path, package)
            all_findings = data["findings"]
            filtered = [
                f for f in all_findings
                if (status_filter is None or f.get("status") == status_filter)
                and (severity_filter is None or f.get("severity") == severity_filter)
            ]
            shown = filtered[:limit]
            return {
                "status": "ok",
                "tool": "findings_list",
                "output": {
                    "package": package,
                    "total": len(filtered),
                    "shown": len(shown),
                    "truncated": len(filtered) > len(shown),
                    "counts": _counts(all_findings),
                    "findings": shown,
                },
            }
        except ValueError as exc:
            return _error("findings_list", str(exc))

    def findings_update(self, args: dict) -> dict:
        package = args.get("package", "")
        finding_id = args.get("finding_id", "")
        updates = {
            "status": args.get("status"),
            "severity": args.get("severity"),
            "confidence": args.get("confidence"),
            "description": args.get("description"),
            "impact": args.get("impact"),
            "recommendation": args.get("recommendation"),
            "evidence": args.get("evidence"),
        }
        updates = {k: v for k, v in updates.items() if v is not None}
        try:
            path = _store_path(package)
            if not isinstance(finding_id, str) or not finding_id:
                raise ValueError("'finding_id' must be a non-empty string")
            if not updates:
                raise ValueError(
                    "provide at least one field to update: status, severity, confidence, "
                    "description, impact, recommendation, evidence"
                )
            with _store_lock(path):
                data = _read_store(path, package)
                target = next((f for f in data["findings"] if f.get("finding_id") == finding_id), None)
                if target is None:
                    raise ValueError(f"finding_id '{finding_id}' not found for package '{package}'")
                merged = normalize_finding(package, updates, existing=target)
                if any(field in updates for field in _TRIAGE_FIELDS):
                    # An analyst has judged this finding: protect that judgement
                    # from the next recorded sweep (see findings_add).
                    merged["triaged"] = True
                dropped = _evidence_dropped(target.get("evidence", []), merged["evidence"], updates)
                merged["created_at"] = target.get("created_at") or _now()
                merged["updated_at"] = _now()
                target.clear()
                target.update(merged)
                data["updated_at"] = _now()
                _write_store(path, data)
                stored = target
        except ValueError as exc:
            return _error("findings_update", str(exc))
        except OSError as exc:
            return _error("findings_update", f"cannot write findings store: {exc}")
        return {
            "status": "ok",
            "tool": "findings_update",
            "output": _with_dropped({"package": package, "finding": stored}, dropped),
        }

    def findings_report(self, args: dict) -> dict:
        package = args.get("package", "")
        fmt = args.get("format", "json")
        include_dismissed = bool(args.get("include_dismissed", False))
        out_path = args.get("output_path")
        try:
            path = _store_path(package)
            if fmt not in _FORMATS:
                raise ValueError("'format' must be one of: " + ", ".join(_FORMATS))
            with _LOCK:  # a read: writes land whole through os.replace
                data = _read_store(path, package)
            findings = [
                f for f in data["findings"]
                if include_dismissed or f.get("status") != "dismissed"
            ]
            counts = _counts(findings)
            if fmt == "json":
                report: Any = {"package": package, "generated_at": _now(), "counts": counts,
                               "findings": findings}
            elif fmt == "sarif":
                report = _sarif_report(package, findings)
            elif fmt == "markdown":
                report = _markdown_report(package, findings, counts)
            else:
                report = _cyclonedx_report(package, findings)
            written = None
            if out_path is not None:
                if not isinstance(out_path, str) or not out_path:
                    raise ValueError("'output_path' must be a non-empty string")
                target = Path(out_path).expanduser()
                if target.suffix.lower() not in _REPORT_SUFFIXES:
                    raise ValueError("'output_path' must end with one of: " + ", ".join(_REPORT_SUFFIXES))
                target.parent.mkdir(parents=True, exist_ok=True)
                content = report if isinstance(report, str) else json.dumps(report, indent=2) + "\n"
                # errors="replace" so a legacy store entry holding a lone surrogate cannot break export
                target.write_text(content, encoding="utf-8", errors="replace")
                written = str(target)
        except ValueError as exc:
            return _error("findings_report", str(exc))
        except OSError as exc:
            return _error("findings_report", f"cannot write report: {exc}")
        return {
            "status": "ok",
            "tool": "findings_report",
            "output": {
                "package": package,
                "format": fmt,
                "finding_count": len(findings),
                "counts": counts,
                "report": report,
                "output_path": written,
                "written": written is not None,
            },
        }
