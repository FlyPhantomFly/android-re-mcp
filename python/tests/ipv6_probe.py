"""Can this host create and bind an IPv6 socket? (R8-1)

Imported by test_sse_transport.py for its per-case skip marks; kept in
its own module so the probe itself is testable without importing the
whole SSE test module.
"""

from __future__ import annotations

import socket


def ipv6_bindable() -> bool:
    """True when an IPv6 socket can be created AND bound.

    Some containers refuse IPv6 socket CREATION outright — OSError 97
    with ``socket.has_ipv6`` still true — so the create is inside the
    try (1.10.0-era created it outside and crashed test collection).
    A socket that was created is always closed.
    """
    sock = None
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock.bind(("::", 0))
        return True
    except OSError:
        return False
    finally:
        if sock is not None:
            sock.close()
