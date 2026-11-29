"""Round-8 Task 1: the IPv6 probe survives hosts that refuse IPv6 sockets.

1.10.0's inline probe created the socket OUTSIDE its try, so a host
whose kernel refuses IPv6 socket creation (OSError 97 — with
socket.has_ipv6 still true) crashed test COLLECTION. The probe now
lives in python/tests/ipv6_probe.py, creates inside the try, and
always closes what it created.

The doubles here subclass socket.SocketType (the C base type) rather
than whatever socket.socket currently points at, so they keep working
under a runner that has globally swapped socket.socket for an
IPv6-raising subclass.
"""

from __future__ import annotations

import socket

import pytest

from ipv6_probe import ipv6_bindable

_REAL_BASE = socket.SocketType  # the C type behind socket.socket


class _NoIPv6(_REAL_BASE):
    """The reviewer's simulation: AF_INET6 creation raises OSError 97."""

    def __init__(self, family=-1, *a, **kw):
        if family == socket.AF_INET6:
            raise OSError(97, "Address family not supported by protocol")
        super().__init__(family, *a, **kw)


class _BindFails(_REAL_BASE):
    """Creation works; the bind raises (the classic no-IPv6-bind host)."""

    def bind(self, address):  # noqa: ANN001
        raise OSError(97, "Address family not supported by protocol")


class _ClosingSpy(_BindFails):
    """Records whether close() ran."""

    closed = False

    def close(self):
        type(self).closed = True
        super().close()


@pytest.fixture()
def patch_socket(monkeypatch):
    def _patch(cls):
        monkeypatch.setattr(socket, "socket", cls)
    return _patch


def test_creation_refused_returns_false(patch_socket):
    patch_socket(_NoIPv6)
    assert ipv6_bindable() is False


def test_bind_refused_returns_false_and_closes(patch_socket):
    _ClosingSpy.closed = False
    patch_socket(_ClosingSpy)
    assert ipv6_bindable() is False
    assert _ClosingSpy.closed is True, "the created socket was left open"


def test_working_socket_returns_true(patch_socket):
    patch_socket(_REAL_BASE)
    assert ipv6_bindable() is True


def test_real_host_capability_is_reported():
    """Without any patching, the probe agrees with a direct attempt."""
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.bind(("::", 0))
        s.close()
        expect = True
    except OSError:
        expect = False
    assert ipv6_bindable() is expect
