"""handlers/protodecode.py — schemaless protobuf and gRPC body decoding for the traffic tools (GAP-4).

No schema and no new dependency: decode the wire format into a JSON tree. A length-delimited field is tried as a
nested message first (bounded depth and size) and falls back to a UTF-8 string or, failing that, to base64 bytes.
gRPC frames (5-byte length prefix, optional per-message gzip) and gRPC-Web (trailer frame, optional base64) are peeled
first. Nothing here raises on bad input: it reports what it could read and marks the rest.
"""
from __future__ import annotations

import base64
import gzip
import struct
from typing import Optional

MAX_DEPTH = 12
MAX_FIELDS = 5000
_WIRE = {0: "varint", 1: "i64", 2: "len", 5: "i32"}


class _Reader:
    __slots__ = ("buf", "pos")

    def __init__(self, buf: bytes):
        self.buf = buf
        self.pos = 0

    def eof(self) -> bool:
        return self.pos >= len(self.buf)

    def varint(self) -> int:
        result = shift = 0
        while True:
            if self.pos >= len(self.buf):
                raise ValueError("truncated varint")
            byte = self.buf[self.pos]
            self.pos += 1
            result |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return result
            shift += 7
            if shift > 63:
                raise ValueError("varint over 64 bits")

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.buf):
            raise ValueError("length past end")
        out = self.buf[self.pos:self.pos + n]
        self.pos += n
        return out


def _zigzag(n: int) -> int:
    return (n >> 1) ^ -(n & 1)


def _looks_like_message(data: bytes, depth: int) -> Optional[list]:
    """Parse data as a message; return its fields, or None if it does not cleanly consume every byte."""
    if not data or depth >= MAX_DEPTH:
        return None
    try:
        fields = _parse(_Reader(data), depth + 1)
    except ValueError:
        return None
    return fields


def _decode_len(data: bytes, depth: int) -> dict:
    """One length-delimited value: nested message, else printable string, else base64 bytes."""
    nested = _looks_like_message(data, depth)
    if nested is not None:
        return {"type": "message", "message": nested}
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is not None and all(c == "\t" or c == "\n" or c == "\r" or c >= " " for c in text):
        return {"type": "string", "value": text}
    out = {"type": "bytes", "size": len(data), "base64": base64.b64encode(data).decode("ascii")}
    packed = _packed_varints(data)
    if packed is not None:
        out["packed_varints"] = packed  # if the field is a packed repeated integer
    return out


def _packed_varints(data: bytes) -> Optional[list]:
    """The bytes read as consecutive varints (a packed repeated integer field), if they read cleanly."""
    reader = _Reader(data)
    values: list = []
    try:
        while not reader.eof() and len(values) < MAX_FIELDS:
            values.append(reader.varint())
    except ValueError:
        return None
    return values if reader.eof() and values else None


def _parse(reader: _Reader, depth: int) -> list:
    fields: list = []
    while not reader.eof():
        if len(fields) >= MAX_FIELDS:
            raise ValueError("too many fields")
        key = reader.varint()
        field_no, wire = key >> 3, key & 7
        if field_no == 0 or wire not in _WIRE:
            raise ValueError(f"bad tag {key}")
        entry: dict = {"field": field_no, "wire_type": _WIRE[wire]}
        if wire == 0:
            value = reader.varint()
            entry["value"] = value
            entry["signed"] = _zigzag(value)  # if the field turns out to be sint32/64
        elif wire == 1:
            raw = reader.take(8)
            entry["value"] = struct.unpack("<q", raw)[0]
            entry["double"] = struct.unpack("<d", raw)[0]
        elif wire == 5:
            raw = reader.take(4)
            entry["value"] = struct.unpack("<i", raw)[0]
            entry["float"] = struct.unpack("<f", raw)[0]
        else:  # wire == 2
            entry.update(_decode_len(reader.take(reader.varint()), depth))
        fields.append(entry)
    return fields


def decode_protobuf(data: bytes) -> Optional[dict]:
    """The message tree, or None when data is not a clean top-level protobuf message."""
    if not data:
        return None
    try:
        fields = _parse(_Reader(data), 0)
    except ValueError:
        return None
    return {"fields": fields}


def _ungzip(data: bytes) -> bytes:
    try:
        return gzip.decompress(data)
    except (OSError, EOFError):
        return data


def decode_grpc(data: bytes, compressed_hint: bool = False) -> Optional[dict]:
    """Length-prefixed gRPC frames. Each: 1 compression byte, 4-byte big-endian length, then the message.
    Returns the list of decoded messages, or None if the framing does not hold."""
    messages: list = []
    pos = 0
    while pos < len(data):
        if pos + 5 > len(data):
            return None
        flag = data[pos]
        if flag not in (0, 1):
            return None
        length = struct.unpack(">I", data[pos + 1:pos + 5])[0]
        body = data[pos + 5:pos + 5 + length]
        if len(body) != length:
            return None
        pos += 5 + length
        if flag == 1 or compressed_hint:
            body = _ungzip(body)
        if flag & 0x80:  # a gRPC-Web trailer frame: ASCII header block, not protobuf
            messages.append({"trailer": body.decode("latin-1")})
        else:
            messages.append(decode_protobuf(body) or {"undecoded_size": len(body)})
    return {"messages": messages} if messages else None


def decode_grpc_web(data: bytes, is_text: bool) -> Optional[dict]:
    """gRPC-Web: the same framing, but -text bodies are base64 and the last frame (flag 0x80) is trailers."""
    if is_text:
        try:
            data = base64.b64decode(data, validate=True)
        except (ValueError, base64.binascii.Error):
            return None
    messages: list = []
    pos = 0
    while pos < len(data):
        if pos + 5 > len(data):
            return None
        flag = data[pos]
        length = struct.unpack(">I", data[pos + 1:pos + 5])[0]
        body = data[pos + 5:pos + 5 + length]
        if len(body) != length:
            return None
        pos += 5 + length
        if flag & 0x80:
            messages.append({"trailer": body.decode("latin-1")})
        elif flag == 1:
            messages.append(decode_protobuf(_ungzip(body)) or {"undecoded_size": len(body)})
        else:
            messages.append(decode_protobuf(body) or {"undecoded_size": len(body)})
    return {"messages": messages} if messages else None


def decode_body(content_type: str, body: bytes, grpc_encoding: str = "") -> Optional[dict]:
    """Pick the decoder from the content type. Returns the decoded tree with a `format`, or None."""
    ct = (content_type or "").split(";")[0].strip().lower()
    compressed = grpc_encoding.strip().lower() in ("gzip", "deflate")
    if ct in ("application/x-protobuf", "application/protobuf"):
        tree = decode_protobuf(body)
        return {"format": "protobuf", **tree} if tree else None
    if ct == "application/grpc" or ct.startswith("application/grpc+"):
        tree = decode_grpc(body, compressed)
        return {"format": "grpc", **tree} if tree else None
    if ct.startswith("application/grpc-web"):
        is_text = "text" in ct
        tree = decode_grpc_web(body, is_text)
        return {"format": "grpc-web", **tree} if tree else None
    return None


MAX_BODY = 1 << 20
MAX_TREE_CHARS = 64 * 1024


def decode_for_flow(message) -> Optional[dict]:
    """``decoded_protobuf`` for a mitmproxy request/response, None when its content type is not protobuf or gRPC.
    Reads the raw (undecoded) body, since gRPC frames carry their own per-message compression."""
    ct = message.headers.get("content-type", "")
    base = ct.split(";")[0].strip().lower()
    if not (base in ("application/x-protobuf", "application/protobuf") or base.startswith("application/grpc")):
        return None
    body = message.raw_content or b""
    if base in ("application/x-protobuf", "application/protobuf"):
        try:
            body = message.get_content(strict=False) or b""  # Content-Encoding (gzip) undone
        except Exception:  # noqa: BLE001
            pass
    if not body:
        return {"format": base, "error": "empty body"}
    if len(body) > MAX_BODY:
        return {"format": base, "error": f"body of {len(body)} bytes is over the {MAX_BODY}-byte decode cap"}
    tree = decode_body(ct, body, message.headers.get("grpc-encoding", ""))
    if tree is None:
        return {"format": base, "error": "the body does not parse as " + base.split("/")[1]}
    import json

    text = json.dumps(tree)
    if len(text) > MAX_TREE_CHARS:
        return {"format": tree.get("format"), "truncated": True,
                "error": f"the decoded tree is {len(text)} characters, over the {MAX_TREE_CHARS} cap"}
    return tree
