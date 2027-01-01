"""GAP-4: schemaless protobuf / gRPC / gRPC-Web decoding in mitm_read_flows and mitm_export_har.

fixtures/protobuf/ holds a real gRPC exchange (grpcio client and server through mitmdump reverse mode, one plain call
and one gzip-compressed frame) and a real application/x-protobuf exchange, the raw bodies cut from those captures, and
protobuf's own parse of each body (truth.json). The decoded trees are checked against that parse by applying the
schema (field numbers from gap4_descriptor.bin) to them. See PROVENANCE.md.
"""
from __future__ import annotations

import base64
import json
import struct
from pathlib import Path

import pytest

from android_re_mcp.handlers import protodecode
from android_re_mcp.handlers.network import NetworkHandler

FIX = Path(__file__).parent / "fixtures" / "protobuf"
DATA = json.loads((FIX / "truth.json").read_text())
TRUTH = DATA["truth"]

# gap4.proto, from gap4_descriptor.bin: field number -> (name, kind)
POINT = {1: ("x", "sint"), 2: ("y", "sint")}
REQUEST = {1: ("user", "string"), 2: ("limit", "uint"), 3: ("where", POINT), 4: ("ratio", "double"),
           5: ("tags", "packed")}
REPLY = {1: ("ok", "bool"), 2: ("token", "bytes"), 3: ("score", "float"), 4: ("points", [POINT])}


def _project(fields: list, schema: dict) -> dict:
    """Read a schemaless tree with a schema, the way a reader who knows the .proto would."""
    out: dict = {}
    for f in fields:
        name, kind = schema[f["field"]]
        if isinstance(kind, list):
            out.setdefault(name, []).append(_project(f["message"], kind[0]))
        elif isinstance(kind, dict):
            out[name] = _project(f["message"], kind)
        elif kind == "sint":
            out[name] = f["signed"]
        elif kind == "uint":
            out[name] = f["value"]
        elif kind == "bool":
            out[name] = bool(f["value"])
        elif kind == "string":
            out[name] = f["value"]
        elif kind == "bytes":
            out[name] = f["base64"]
        elif kind == "double":
            out[name] = f["double"]
        elif kind == "float":
            out[name] = f["float"]
        elif kind == "packed":
            out[name] = f["packed_varints"]
    return out


def _body(name: str) -> bytes:
    return (FIX / f"{name}.bin").read_bytes()


@pytest.mark.parametrize("name,schema", [
    ("grpc_plain_request", REQUEST), ("grpc_plain_response", REPLY),
    ("grpc_gzip_request", REQUEST), ("grpc_gzip_response", REPLY),
])
def test_grpc_bodies_match_protobufs_own_parse(name, schema):
    t = TRUTH[name]
    tree = protodecode.decode_body("application/grpc", _body(name), t["grpc_encoding"] or "")
    assert tree["format"] == "grpc" and len(tree["messages"]) == 1
    assert _project(tree["messages"][0]["fields"], schema) == t["message"]


def test_the_gzip_call_really_carries_a_compressed_frame():
    assert TRUTH["grpc_gzip_request"]["frame_flag"] == 1 and _body("grpc_gzip_request")[0] == 1
    assert TRUTH["grpc_plain_request"]["frame_flag"] == 0


@pytest.mark.parametrize("name,schema", [("xprotobuf_request", REQUEST), ("xprotobuf_response", REPLY)])
def test_x_protobuf_bodies_match(name, schema):
    tree = protodecode.decode_body("application/x-protobuf", _body(name))
    assert tree["format"] == "protobuf"
    assert _project(tree["fields"], schema) == TRUTH[name]["message"]


def _grpc_web(body: bytes) -> bytes:
    """The captured gRPC frame plus the captured trailers as a gRPC-Web trailer frame (flag 0x80, the trailer block
    as HTTP/1 header lines), as the gRPC-Web protocol carries them in the body."""
    trailers = "".join(f"{k}:{v}\r\n" for k, v in DATA["grpc_trailers"]["grpc_plain"].items()).encode()
    return body + bytes([0x80]) + struct.pack(">I", len(trailers)) + trailers


@pytest.mark.parametrize("ct,encode", [("application/grpc-web+proto", lambda b: b),
                                       ("application/grpc-web-text", base64.b64encode)])
def test_grpc_web_and_its_text_form(ct, encode):
    tree = protodecode.decode_body(ct, encode(_grpc_web(_body("grpc_plain_response"))))
    assert tree["format"] == "grpc-web"
    assert _project(tree["messages"][0]["fields"], REPLY) == TRUTH["grpc_plain_response"]["message"]
    expected = "".join(f"{k}:{v}\r\n" for k, v in DATA["grpc_trailers"]["grpc_plain"].items())
    assert tree["messages"][1] == {"trailer": expected} and "grpc-status:0\r\n" in expected


def test_bad_bodies_are_reported_not_raised():
    good = _body("xprotobuf_request")
    assert protodecode.decode_body("application/x-protobuf", good[:-1]) is None  # cut inside the last field
    assert protodecode.decode_body("application/grpc", _body("grpc_plain_request")[:-1]) is None  # frame short
    assert protodecode.decode_body("application/grpc", b"\x07" + _body("grpc_plain_request")[1:]) is None  # bad flag
    assert protodecode.decode_body("application/x-protobuf", b"\x00\x01") is None  # field number 0
    assert protodecode.decode_body("application/json", good) is None
    assert protodecode.decode_body("application/grpc-web-text", b"not base64!!") is None


def test_nesting_is_bounded():
    # a message nested deeper than MAX_DEPTH: the innermost levels come back as bytes, not recursion errors
    inner = b"\x08\x01"
    for _ in range(protodecode.MAX_DEPTH + 5):
        inner = b"\x0a" + bytes([len(inner)]) + inner if len(inner) < 128 else inner
    tree = protodecode.decode_protobuf(inner)
    depth, node = 0, tree["fields"][0]
    while node.get("type") == "message":
        depth += 1
        node = node["message"][0]
    assert depth <= protodecode.MAX_DEPTH and node["type"] in ("bytes", "string")


class _Msg:
    def __init__(self, ct, body, encoding=None):
        self.headers = {"content-type": ct, **({"grpc-encoding": encoding} if encoding else {})}
        self.raw_content = body

    def get_content(self, strict=False):
        return self.raw_content


def test_decode_for_flow_caps_and_errors(monkeypatch):
    assert protodecode.decode_for_flow(_Msg("text/html", b"<p>")) is None
    assert protodecode.decode_for_flow(_Msg("application/grpc", b""))["error"] == "empty body"
    assert "does not parse" in protodecode.decode_for_flow(_Msg("application/x-protobuf", b"\x00\x01"))["error"]
    monkeypatch.setattr(protodecode, "MAX_BODY", 10)
    assert "decode cap" in protodecode.decode_for_flow(_Msg("application/grpc", _body("grpc_plain_request")))["error"]
    monkeypatch.setattr(protodecode, "MAX_BODY", 1 << 20)
    monkeypatch.setattr(protodecode, "MAX_TREE_CHARS", 50)
    assert protodecode.decode_for_flow(_Msg("application/grpc", _body("grpc_plain_request")))["truncated"] is True


def test_read_flows_adds_decoded_protobuf():
    pytest.importorskip("mitmproxy")
    out = NetworkHandler().mitm_read_flows({"capture_path": str(FIX / "grpc_capture.mitm")})["output"]
    assert len(out["flows"]) == 2
    for flow, label in zip(out["flows"], ("grpc_plain", "grpc_gzip"), strict=True):
        assert _project(flow["request_decoded_protobuf"]["messages"][0]["fields"], REQUEST) == \
            TRUTH[f"{label}_request"]["message"]
        assert _project(flow["response_decoded_protobuf"]["messages"][0]["fields"], REPLY) == \
            TRUTH[f"{label}_response"]["message"]


def test_har_comment_carries_the_tree_and_the_body_is_unchanged(tmp_path):
    pytest.importorskip("mitmproxy")
    har = tmp_path / "x.har"
    res = NetworkHandler().mitm_export_har({"capture_path": str(FIX / "xprotobuf_capture.mitm"),
                                            "output_path": str(har)})
    assert res["status"] == "ok", res
    entry = json.loads(har.read_text())["log"]["entries"][0]
    content = entry["response"]["content"]
    assert base64.b64decode(content["text"]) == _body("xprotobuf_response")
    tree = json.loads(content["comment"].split("decoded_protobuf: ", 1)[1])
    assert _project(tree["fields"], REPLY) == TRUTH["xprotobuf_response"]["message"]
    req_tree = json.loads(entry["request"]["postData"]["comment"].split("decoded_protobuf: ", 1)[1])
    assert _project(req_tree["fields"], REQUEST) == TRUTH["xprotobuf_request"]["message"]
