"""Round-9 L1: the IPv6 probe survives hosts that refuse IPv6 sockets.

1.10.0's inline probe created the socket OUTSIDE its try, so a host
whose kernel refuses IPv6 socket creation (OSError 97 — with
socket.has_ipv6 still true) crashed test COLLECTION. The probe lives in
python/tests/ipv6_probe.py, creates inside the try, and always closes
what it created.

The doubles are **pure-Python fakes** that never touch the OS: they are
installed with ``monkeypatch.setattr(socket, "socket", Fake)``. The
previous doubles subclassed ``socket.SocketType`` (the C base type) so
they would keep working under a runner that swapped ``socket.socket`` —
but on a host without IPv6 they constructed REAL AF_INET6 sockets and
failed (the round-8 reviewer saw two failures on such a host).
"""

from __future__ import annotations

import socket

import pytest

from ipv6_probe import ipv6_bindable


class _FakeSocket:
    """A socket-shaped object that never calls into the OS."""

    instances: list["_FakeSocket"] = []

    def __init__(self, family=-1, type=-1):
        self.family = family
        self.type = type
        self.bound = None
        self.closed = False
        self.__class__.instances.append(self)

    def bind(self, address):  # noqa: ANN001
        self.bound = address

    def close(self):
        self.closed = True


class _CreationRefused(_FakeSocket):
    """The reviewer's simulation: AF_INET6 creation raises OSError 97."""

    def __init__(self, family=-1, type=-1):
        if family == socket.AF_INET6:
            raise OSError(97, "Address family not supported by protocol")
        super().__init__(family, type)


class _BindRefused(_FakeSocket):
    """Creation works; the bind raises (the classic no-IPv6-bind host)."""

    def bind(self, address):  # noqa: ANN001
        raise OSError(97, "Address family not supported by protocol")


@pytest.fixture()
def patch_socket(monkeypatch):
    def _patch(cls):
        cls.instances = []
        monkeypatch.setattr(socket, "socket", cls)
    return _patch


def test_creation_refused_returns_false(patch_socket):
    patch_socket(_CreationRefused)
    assert ipv6_bindable() is False


def test_bind_refused_returns_false_and_closes(patch_socket):
    patch_socket(_BindRefused)
    assert ipv6_bindable() is False
    assert _BindRefused.instances, "the probe must have created the socket"
    assert _BindRefused.instances[0].closed is True, "the created socket was left open"


def test_working_socket_returns_true(patch_socket):
    patch_socket(_FakeSocket)
    assert ipv6_bindable() is True
    assert _FakeSocket.instances[0].bound == ("::", 0)
    assert _FakeSocket.instances[0].closed is True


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
