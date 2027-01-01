"""handlers/mitmmodes.py — mitm_start modes, host filters, rewrite rules and the transparent redirect (GAP-30).

Pure helpers: argument checks, the mitmdump argv, the WireGuard client config from mitmproxy's key file, the iptables
rules of transparent mode and the uid lookup parser. The handler in network.py runs them.
"""
from __future__ import annotations

import json
import re
import socket
from pathlib import Path
from typing import Optional

MODES = ("regular", "wireguard", "transparent")
LIST_KEYS = ("ignore_hosts", "allow_hosts", "modify_headers", "modify_body")
MAX_LIST = 32
MAX_ITEM = 500
WIREGUARD_PORT = 51820
# transparent: the app's TCP to these ports goes to the proxy; its UDP 443 (QUIC) is dropped so it falls back to TCP
REDIRECT_PORTS = (80, 443)
_PACKAGE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")


def check_args(args: dict) -> Optional[str]:
    """None when the mode/list arguments are usable, else the reason."""
    mode = args.get("mode") or "regular"
    if mode not in MODES:
        return f"'mode' must be one of {', '.join(MODES)}"
    for key in LIST_KEYS:
        value = args.get(key)
        if value is None:
            continue
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            return f"'{key}' must be a list of strings"
        if len(value) > MAX_LIST:
            return f"'{key}' takes at most {MAX_LIST} entries"
        for item in value:
            if not item or len(item) > MAX_ITEM or any(c in item for c in "\r\n\x00"):
                return f"'{key}' entries must be 1–{MAX_ITEM} characters on one line"
            if key in ("ignore_hosts", "allow_hosts"):
                try:
                    re.compile(item)
                except re.error as exc:
                    return f"'{key}' entry {item!r} is not a regular expression: {exc}"
    if args.get("ignore_hosts") and args.get("allow_hosts"):
        return "'ignore_hosts' and 'allow_hosts' cannot be combined (mitmproxy takes one or the other)"
    if mode == "transparent":
        package = args.get("package")
        if not package:
            return ("mode 'transparent' needs 'package' (the app whose traffic is redirected); 'package' is "
                    "offered only with the device-extra tool group on")
        if not isinstance(package, str) or not _PACKAGE.match(package):
            return "'package' must be an Android package name"
    wg_port = args.get("wireguard_port")
    if wg_port is not None and (not isinstance(wg_port, int) or isinstance(wg_port, bool) or not 0 < wg_port < 65536):
        return "'wireguard_port' must be a port number"
    return None


def mitmdump_argv(mitmdump: str, args: dict, port: int, capture_path: str, key_file: Optional[Path]) -> list[str]:
    """The mitmdump command line for a mode (transparent runs the regular proxy: the phone's iptables send the
    app's connections to it, and mitmproxy routes raw TLS by its SNI and plain HTTP by its Host header)."""
    mode = args.get("mode") or "regular"
    argv = [mitmdump]
    if mode == "wireguard":
        wg_port = args.get("wireguard_port") or WIREGUARD_PORT
        argv += ["--mode", f"wireguard:{key_file}@{wg_port}"]
    else:
        argv += ["--listen-host", "127.0.0.1", "-p", str(port)]
    for key, flag in (("ignore_hosts", "--ignore-hosts"), ("allow_hosts", "--allow-hosts")):
        for item in args.get(key) or []:
            argv += [flag, item]
    for key in ("modify_headers", "modify_body"):
        for item in args.get(key) or []:
            argv += ["--set", f"{key}={item}"]
    argv += ["-w", capture_path]
    return argv


def host_address() -> Optional[str]:
    """The host's address on the route to the internet (what a phone on the same network would reach); no packet is
    sent: connecting a UDP socket only picks the route."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # TEST-NET-1, never routed
            return s.getsockname()[0]
    except OSError:
        return None


def wireguard_client_config(key_file: Path, endpoint_host: Optional[str], wg_port: int) -> dict:
    """The client config for the WireGuard app, from mitmproxy's key file (the same text mitmdump prints)."""
    keys = json.loads(key_file.read_text())
    from mitmproxy_rs import wireguard  # installed with mitmproxy

    server_pub = wireguard.pubkey(keys["server_key"])
    endpoint = f"{endpoint_host or '<host address>'}:{wg_port}"
    text = "\n".join([
        "[Interface]",
        f"PrivateKey = {keys['client_key']}",
        "Address = 10.0.0.1/32",
        "DNS = 10.0.0.53",
        "",
        "[Peer]",
        f"PublicKey = {server_pub}",
        "AllowedIPs = 0.0.0.0/0",
        f"Endpoint = {endpoint}",
    ])
    return {"config": text, "endpoint": endpoint, "server_public_key": server_pub}


def parse_package_uid(text: str, package: str) -> Optional[int]:
    """``cmd package list packages -U <pkg>`` prints every package containing the name; take the exact one."""
    for line in (text or "").splitlines():
        m = re.match(r"^package:(\S+)\s+uid:(\d+)", line.strip())
        if m and m.group(1) == package:
            return int(m.group(2))
    return None


def redirect_rules(uid: int, port: int) -> list[list[str]]:
    """The rules transparent mode adds, in order; each is removed with the same spec and -D, in reverse.
    IPv4 TCP 80/443 of the uid → 127.0.0.1:port (adb reverse to the host proxy); IPv6 TCP 80/443 and UDP 443 of the
    uid dropped so the app falls back to IPv4 and to TCP (adb reverse listens on IPv4 loopback only)."""
    owner = ["-m", "owner", "--uid-owner", str(uid)]
    rules: list[list[str]] = []
    for dport in REDIRECT_PORTS:
        rules.append(["iptables", "-t", "nat", "-A", "OUTPUT", "-p", "tcp", *owner, "--dport", str(dport),
                      "-j", "DNAT", "--to-destination", f"127.0.0.1:{port}"])
    for dport in REDIRECT_PORTS:
        rules.append(["ip6tables", "-A", "OUTPUT", "-p", "tcp", *owner, "--dport", str(dport), "-j", "DROP"])
    rules.append(["iptables", "-A", "OUTPUT", "-p", "udp", *owner, "--dport", "443", "-j", "DROP"])
    rules.append(["ip6tables", "-A", "OUTPUT", "-p", "udp", *owner, "--dport", "443", "-j", "DROP"])
    return rules


def delete_spec(rule: list[str]) -> list[str]:
    """The -D form of an -A rule."""
    return ["-D" if part == "-A" else part for part in rule]
