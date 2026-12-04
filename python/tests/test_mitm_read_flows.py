"""Regression test for the F-12 review finding (2026-12-03).

`mitm_read_flows`'s reader script sliced `get_text(strict=False)`
directly. mitmproxy's `get_text` returns None when a message body was
never set (a real flow state, produced by `mitmproxy.test.tflow` with
`request.content = None`), so one such flow killed the whole reader:
the tool answered `error` with a TypeError traceback for a capture it
should have read. The HAR path already guarded with `or ''`; the JSON
reader now does too.

Gated on the `[network]` extra: it needs the real mitmproxy io module.
"""

import importlib.util

import pytest

from android_re_mcp.handlers.network import NetworkHandler

HAS_MITMPROXY = importlib.util.find_spec("mitmproxy") is not None
require_mitmproxy = pytest.mark.skipif(
    not HAS_MITMPROXY, reason="mitmproxy not installed")


@pytest.fixture()
def none_body_capture(tmp_path):
    """A real .mitm capture (written with mitmproxy's own FlowWriter)
    holding three flow shapes: a never-set request body with no response,
    an empty body pair, and a normal flow."""
    from mitmproxy import http, io as mio
    from mitmproxy.test.tflow import tflow

    f_none = tflow()
    f_none.request.content = None      # get_text(strict=False) → None
    f_none.response = None             # no response (pending)

    f_empty = tflow()
    f_empty.request.content = b""
    f_empty.response = http.Response.make(200, b"")

    f_ok = tflow()
    f_ok.request.content = b"a=1"
    f_ok.response = http.Response.make(200, b"done")

    path = tmp_path / "flows.mitm"
    with open(path, "wb") as fh:
        w = mio.FlowWriter(fh)
        for f in (f_none, f_empty, f_ok):
            w.add(f)
    return str(path)


@require_mitmproxy
def test_reader_survives_a_none_body_and_reports_the_flows(none_body_capture):
    out = NetworkHandler().mitm_read_flows({"capture_path": none_body_capture})
    assert out["status"] == "ok", out.get("error")
    flows = out["output"]["flows"]
    assert out["output"]["total_flows"] == 3
    assert len(flows) == 3
    # the never-set body reads as an empty string, not a crash
    assert flows[0]["request_body"] == ""
    assert flows[0]["response_body"] == ""       # no response
    assert flows[0]["response_code"] is None
    assert flows[1]["request_body"] == ""        # empty body
    assert flows[1]["response_body"] == ""
    assert flows[2]["request_body"] == "a=1"
    assert flows[2]["response_body"] == "done"
