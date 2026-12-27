"""crypto_evidence: paired-bytes verification against digests, HMACs and byte transforms.

The analysis cases are ported from AndroidDecryptHub (MIT, Copyright (c) 2026 taisuii),
daemon/test/crypto_evidence.test.ts at a0a2077f, with this repo's snake_case keys. The digest and
HMAC vectors are the published ones (RFC 1321 test suite, RFC 4231 test case 1).
"""

from __future__ import annotations

import copy
import hashlib
import hmac

import pytest

from android_re_mcp.handlers.crypto_evidence import LIMITS, CryptoEvidenceHandler, EvidenceError, analyze


def raw(hex_text: str, call_id: str = "call1") -> dict:
    return {"hex": hex_text, "complete": True, "source": {"kind": "oracle", "session": "test", "call_id": call_id}}


def text(utf8: str, call_id: str = "call1") -> dict:
    return {"utf8": utf8, "complete": True, "source": {"kind": "oracle", "session": "test", "call_id": call_id}}


def digest(value: str, algorithm: str = "md5") -> str:
    return hashlib.new(algorithm, value.encode()).hexdigest()


def sample(oid: str = "a") -> dict:
    return {"id": oid, "input": text("abc"), "output": raw(digest("abc")), "algorithms": ["md5"], "role": "intermediate"}


def test_public_md5_example():
    assert digest("abc") == "900150983cd24fb0d6963f7d28e17f72"
    report = analyze({"observations": [sample()]})
    assert report["counts"]["matched"] == 1
    assert report["rows"][0]["matched"] == ["md5"]


def test_published_digest_and_hmac_vectors():
    r = analyze({"observations": [
        {"id": "empty-md5", "input": text(""), "output": raw("d41d8cd98f00b204e9800998ecf8427e"),
         "algorithms": ["md5"], "role": "intermediate"},
        {"id": "rfc4231", "input": text("Hi There"), "key": raw("0b" * 20),
         "output": raw("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
         "algorithms": ["hmac-sha256"]},
    ]})
    assert r["counts"]["matched"] == 2
    assert r["rows"][0]["role"] == "intermediate"
    assert "intermediate primitive is not a verified final" in r["caveat"]
    assert r["rows"][1]["key"]["source"]["kind"] == "oracle"
    assert "hex" not in r["rows"][1]["key"]  # raw bytes are fingerprinted, never echoed


def test_raw_digest_hexdigest_text_and_encoding_are_separate_checks():
    md5 = digest("abc")
    r = analyze({"observations": [
        sample("primitive"),
        {"id": "wrong-final", "role": "final", "algorithms": ["md5"], "input": text("abc"), "output": text(md5)},
        {"id": "encoding", "role": "final", "algorithms": ["hex-lower"], "input": raw(md5), "output": text(md5)},
    ]})
    assert [row["checks"][0]["status"] for row in r["rows"]] == ["matched", "mismatched", "matched"]
    assert [(link["from"], link["to"]) for link in r["content_links"]] == [("primitive", "encoding")]


def test_missing_truncated_and_unknown_completeness_are_unavailable():
    missing = sample("missing")
    del missing["output"]
    short = sample("short")
    short["input"]["expected_bytes"] = 10
    unknown = sample("unknown")
    del unknown["output"]["complete"]
    r = analyze({"observations": [missing, short, unknown],
                 "loss": {"complete": False, "dropped": 3, "store_loss": "evicted window"}})
    assert (r["counts"]["tested"], r["counts"]["mismatched"], r["counts"]["unavailable"]) == (0, 0, 3)
    assert r["complete"] is False and r["loss"]["dropped"] == 3
    assert "length 3 differs from expected 10" in r["rows"][1]["checks"][0]["reason"]
    assert "completeness was not established" in r["rows"][2]["checks"][0]["reason"]


def test_supplied_pairs_and_capture_coverage_are_separate_signals():
    unknown = analyze({"observations": [sample()]})
    assert (unknown["analysis_complete"], unknown["capture_collection_complete"], unknown["complete"]) == (True, None, False)
    assert analyze({"observations": [sample()], "loss": {"complete": True, "dropped": 0}})["complete"] is True
    dropped = analyze({"observations": [sample()], "loss": {"complete": True, "dropped": 1}})
    assert (dropped["analysis_complete"], dropped["capture_collection_complete"], dropped["complete"]) == (True, False, False)


def test_same_thread_alone_is_insufficient():
    def make(oid: str, patch: dict) -> dict:
        o = sample(oid)
        src = {"kind": "hook-window", "session": "test", "tid": 7, "hook_id": 1, "seq": 9}
        o["input"]["source"] = src
        o["output"]["source"] = {**src, **patch}
        return o

    thread_only = sample("thread-only")
    thread_only["input"]["source"] = {"kind": "capture", "session": "test", "tid": 7}
    thread_only["output"]["source"] = {"kind": "capture", "session": "test", "tid": 7}
    r = analyze({"observations": [make("ok", {}), make("wrong-hook", {"hook_id": 2}), make("wrong-tid", {"tid": 8}),
                                  make("wrong-session", {"session": "other"}), make("wrong-seq", {"seq": 10}), thread_only]})
    assert (r["counts"]["matched"], r["counts"]["unavailable"]) == (1, 5)
    assert r["rows"][0]["pairing"]["basis"] == "same-hook-invocation"
    for row in r["rows"][1:]:
        assert row["pairing"]["paired"] is False, row["id"]


def test_shared_call_id_crosses_threads_but_not_sessions():
    o = sample()
    o["input"]["source"]["tid"] = 7
    o["output"]["source"]["tid"] = 8
    assert analyze({"observations": [o]})["counts"]["matched"] == 1
    o["output"]["source"]["session"] = "another-session"
    assert analyze({"observations": [o]})["counts"]["unavailable"] == 1


def test_analyst_pairing_is_explicit_and_cannot_override_contradictions():
    o = sample()
    o["input"]["source"] = {"kind": "manual"}
    o["output"]["source"] = {"kind": "manual"}
    assert analyze({"observations": [o]})["counts"]["unavailable"] == 1
    o["pairing"] = {"basis": "analyst", "note": "same controlled invocation; an external recorder supplied both buffers"}
    r = analyze({"observations": [o]})
    assert r["counts"]["matched"] == 1 and r["rows"][0]["pairing"]["basis"] == "analyst-declared"
    o["input"]["source"]["tid"] = 1
    o["output"]["source"]["tid"] = 2
    assert analyze({"observations": [o]})["counts"]["unavailable"] == 1
    sessions = sample()
    sessions["input"]["source"] = {"kind": "manual", "session": "one"}
    sessions["output"]["source"] = {"kind": "manual", "session": "two"}
    sessions["pairing"] = {"basis": "analyst", "note": "declared"}
    assert analyze({"observations": [sessions]})["rows"][0]["pairing"]["reason"].startswith("input/output have conflicting session")
    blank = sample()
    blank["input"]["source"] = blank["output"]["source"] = {"kind": "manual"}
    blank["pairing"] = {"basis": "analyst", "note": "   "}
    assert analyze({"observations": [blank]})["counts"]["unavailable"] == 1


def test_parameter_fingerprints_separate_rotating_keys():
    def make(oid: str, key: str) -> dict:
        mac = hmac.new(key.encode(), b"message", "sha256").hexdigest()
        return {"id": oid, "parameter_label": "fixed-label", "algorithms": ["hmac-sha256"],
                "input": text("message"), "key": text(key, "initialization"), "output": raw(mac)}

    r = analyze({"observations": [make("one", "k1"), make("two", "k2"), make("three", "k1")]})
    assert r["counts"]["matched"] == 3 and len(r["parameter_groups"]) == 2
    assert sorted(len(g["observations"]) for g in r["parameter_groups"]) == [1, 2]
    assert r["parameter_groups"][0]["key_sources"][0]["call_id"] == "initialization"


def test_content_links_need_whole_exact_bytes():
    r = analyze({"observations": [
        {"id": "binary", "input": raw("00ff"), "output": raw("00ff"), "algorithms": ["identity"]},
        {"id": "equal-other-call", "input": raw("00ff", "elsewhere"), "output": raw("00ff", "elsewhere"), "algorithms": ["identity"]},
        {"id": "substring", "input": raw("ff"), "output": raw("ff"), "algorithms": ["identity"]},
        {"id": "empty", "input": raw(""), "output": raw(""), "algorithms": ["identity"]},
    ]})
    assert len(r["content_links"]) == 2
    assert all(link["shared_call_id"] is False for link in r["content_links"])
    assert not any(link["to"] in ("substring", "empty") for link in r["content_links"])
    assert "not execution order, causal flow" in r["caveat"]


def test_chunked_input_is_not_attributed_to_its_first_chunk():
    r = analyze({"observations": [
        {"id": "producer", "input": raw("0102"), "output": raw("0102"), "algorithms": ["identity"]},
        {"id": "mixed", "input": [raw("01"), raw("02", "different-call")], "output": raw("0102"), "algorithms": ["identity"]},
    ]})
    assert r["rows"][1]["pairing"]["paired"] is False
    link = next(link for link in r["content_links"] if link["from"] == "producer" and link["to"] == "mixed")
    assert link["shared_call_id"] is False


def test_bad_encodings_and_short_masks_are_unavailable():
    bad = sample("bad-hex")
    bad["output"]["hex"] = "01zz"
    b64 = sample("bad-b64")
    b64["output"] = {"b64": "YR==", "complete": True, "source": {"kind": "manual"}}
    mask = {"id": "mask", "input": raw("010203"), "output": raw("000000"), "params": {"xor": raw("ff")}, "algorithms": ["xor"]}
    r = analyze({"observations": [bad, b64, mask]})
    assert (r["counts"]["unavailable"], r["counts"]["mismatched"]) == (3, 0)
    assert "exactly the input length" in r["rows"][2]["checks"][0]["reason"]


def test_transforms():
    data = bytes([1, 2, 250])
    add, xor = bytes([1, 1, 10]), bytes([0xFF, 0, 0x0F])
    expected = bytes(((b + a) & 0xFF) ^ x for b, a, x in zip(data, add, xor, strict=True))
    r = analyze({"observations": [
        {"id": "ax", "input": raw(data.hex()), "output": raw(expected.hex()),
         "params": {"add": raw(add.hex()), "xor": raw(xor.hex())}, "algorithms": ["add-xor", "xor"]},
        {"id": "b64", "input": text("hello"), "output": text("aGVsbG8="), "algorithms": ["base64", "hex-upper"]},
        {"id": "upper", "input": raw("abcd"), "output": text("ABCD"), "algorithms": ["hex-upper"]},
    ]})
    assert [row["matched"] for row in r["rows"]] == [["add-xor"], ["base64"], ["hex-upper"]]
    statuses = {c["algorithm"]: c["status"] for c in r["rows"][0]["checks"]}
    assert statuses == {"add-xor": "matched", "xor": "mismatched"}


def test_default_candidates_add_hmac_only_with_a_key():
    plain = analyze({"observations": [{"id": "x", "input": text("abc"), "output": raw(digest("abc"))}]})
    assert [c["algorithm"] for c in plain["rows"][0]["checks"]] == ["md5", "sha1", "sha256", "sha512"]
    keyed = analyze({"observations": [{"id": "x", "input": text("abc"), "key": text("k"), "output": raw(digest("abc"))}]})
    assert len(keyed["rows"][0]["checks"]) == 8
    via = analyze({"observations": [{"id": "x", "input": text("abc"), "output": raw(digest("abc", "sha1"))}],
                   "candidates": ["sha1"]})
    assert via["rows"][0]["matched"] == ["sha1"]


def test_bounds():
    with pytest.raises(EvidenceError, match="unique id"):
        analyze({"observations": [sample(), sample()]})
    with pytest.raises(EvidenceError, match="supported"):
        analyze({"observations": [sample()], "candidates": ["guessed"]})
    huge = sample()
    huge["input"] = raw("aa" * (LIMITS["field_bytes"] + 1))
    with pytest.raises(EvidenceError, match="field exceeds"):
        analyze({"observations": [huge]})
    with pytest.raises(EvidenceError, match="1..128"):
        analyze({"observations": [sample(str(i)) for i in range(129)]})
    with pytest.raises(EvidenceError, match="1..128"):
        analyze({"observations": []})
    with pytest.raises(EvidenceError, match="role"):
        analyze({"observations": [dict(sample(), role="bogus")]})
    with pytest.raises(EvidenceError, match="dropped"):
        analyze({"observations": [sample()], "loss": {"dropped": -1}})


def test_input_is_not_modified():
    request = {"observations": [sample(), {"id": "b", "input": [text("a"), text("bc")], "output": raw(digest("abc"))}]}
    before = copy.deepcopy(request)
    analyze(request)
    assert request == before


# ── the tool and the server ───────────────────────────────────────────────

def test_tool_actions():
    handler = CryptoEvidenceHandler()
    listed = handler.crypto_evidence({"action": "algorithms"})
    assert listed["status"] == "ok" and "hmac-sha256" in listed["output"]["algorithms"]
    ok = handler.crypto_evidence({"observations": [sample()]})
    assert ok["status"] == "ok" and ok["output"]["counts"]["matched"] == 1
    bad = handler.crypto_evidence({"observations": []})
    assert bad["status"] == "error" and bad["reason"] == "invalid_evidence"


def test_server_schema_refuses_a_bad_candidate_before_the_handler():
    from android_re_mcp.server import _schema_problem
    assert _schema_problem("crypto_evidence", {"observations": [sample()], "candidates": ["guessed"]}) is not None
    assert _schema_problem("crypto_evidence", {"observations": [sample()], "extra": 1}) is not None
    assert _schema_problem("crypto_evidence", {"observations": [sample()]}) is None
