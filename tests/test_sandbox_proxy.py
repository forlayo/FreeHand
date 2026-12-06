"""Tests for the host-side HTTP/HTTPS CONNECT + SOCKS5 egress proxy and authenticated MCP sandbox bridge."""
from __future__ import annotations

import base64
import http.server
import json
import os
import socket
import struct
import threading
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest

from freehand import cli, sandbox
from freehand.sandbox.mcp_bridge import BRIDGE_ENV, TOKEN_ENV, McpBridge, bridge_call
from freehand.sandbox.proxy import EgressProxy, domain_allowed, is_blocked_ip


def test_is_blocked_ip_covers_private_loopback_metadata_and_ipv4_mapped():
    for blocked in (
        "127.0.0.1", "127.255.255.254", "::1",
        "10.0.0.1", "172.16.0.1", "192.168.1.5",
        "169.254.169.254", "fe80::1",
        "100.64.0.1", "100.127.255.254",
        "0.0.0.0", "::",
        "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.5",
        "not-an-ip",
    ):
        assert is_blocked_ip(blocked), f"expected {blocked} to be blocked"

    for public in ("1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"):
        assert not is_blocked_ip(public), f"expected {public} to be allowed"


def test_domain_allowed_rules():
    allowed = ("pypi.org", "*.github.com", "custom.local:8443")
    assert not domain_allowed("pypi.org", 443, "off", allowed)
    assert domain_allowed("pypi.org", 443, "allowlist", allowed)
    assert domain_allowed("PYPI.ORG.", 80, "allowlist", allowed)
    assert not domain_allowed("pypi.org", 8080, "allowlist", allowed)
    assert domain_allowed("api.github.com", 443, "allowlist", allowed)
    assert domain_allowed("github.com", 443, "allowlist", allowed)
    assert not domain_allowed("evilgithub.com", 443, "allowlist", allowed)
    assert domain_allowed("custom.local", 8443, "allowlist", allowed)
    assert not domain_allowed("custom.local", 443, "allowlist", allowed)
    assert domain_allowed("anything.example", 443, "full", ())


def _start_local_http_server():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"local-http-ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1]


def test_egress_proxy_enforces_auth_allowlist_and_ssrf_blocking():
    target_srv, target_port = _start_local_http_server()
    # Strict proxy (default allow_private_for_tests=False) must block 127.0.0.1 SSRF even in `full` mode.
    strict = EgressProxy(network_mode="full", require_auth=True)
    strict.start()
    try:
        # Missing auth -> 407.
        with socket.create_connection(("127.0.0.1", strict.port), timeout=5) as s:
            s.sendall(f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n".encode())
            resp = s.recv(4096)
            assert b"407 Proxy Authentication Required" in resp

        # Valid auth targeting loopback -> 403 SSRF blocked.
        auth = base64.b64encode(f"fh:{strict.token}".encode()).decode()
        with socket.create_connection(("127.0.0.1", strict.port), timeout=5) as s:
            s.sendall((
                f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{target_port}\r\n"
                f"Proxy-Authorization: Basic {auth}\r\n\r\n"
            ).encode())
            resp = s.recv(4096)
            assert b"403 Forbidden" in resp
    finally:
        strict.close()

    # Allowlist proxy with test loopback permitted verifies happy-path HTTP GET, CONNECT tunnel, and denied host.
    proxy = EgressProxy(
        network_mode="allowlist",
        allowed_domains=(f"127.0.0.1:{target_port}",),
        require_auth=True,
        allow_private_for_tests=True,
    )
    endpoint = proxy.start()
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": endpoint}))
        with opener.open(f"http://127.0.0.1:{target_port}/hello", timeout=5) as resp:
            assert resp.status == 200
            assert resp.read() == b"local-http-ok"

        # Disallowed domain -> 403.
        with pytest.raises(urllib.error.HTTPError) as exc:
            opener.open("http://blocked.example/", timeout=5)
        assert exc.value.code == 403

        # HTTPS-style CONNECT tunnel to allowed host:port succeeds and relays raw HTTP.
        auth = base64.b64encode(f"fh:{proxy.token}".encode()).decode()
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as s:
            s.sendall((
                f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{target_port}\r\n"
                f"Proxy-Authorization: Basic {auth}\r\n\r\n"
            ).encode())
            head = s.recv(4096)
            assert b"200 Connection Established" in head
            s.sendall(b"GET /tunnel HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            data = b""
            while chunk := s.recv(4096):
                data += chunk
            assert b"local-http-ok" in data
    finally:
        proxy.close()
        target_srv.shutdown()
        target_srv.server_close()


def test_egress_proxy_socks5_auth_and_tunnel():
    target_srv, target_port = _start_local_http_server()
    proxy = EgressProxy(
        network_mode="allowlist",
        allowed_domains=(f"127.0.0.1:{target_port}",),
        require_auth=True,
        allow_private_for_tests=True,
    )
    proxy.start()
    try:
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as s:
            s.sendall(b"\x05\x01\x02")
            assert s.recv(2) == b"\x05\x02"
            user, pw = b"fh", proxy.token.encode()
            s.sendall(bytes([1, len(user)]) + user + bytes([len(pw)]) + pw)
            assert s.recv(2) == b"\x01\x00"
            # CONNECT 127.0.0.1:target_port (ATYP=1 IPv4)
            s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", target_port))
            reply = s.recv(10)
            assert reply[:2] == b"\x05\x00"
            s.sendall(b"GET /socks HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            data = b""
            while chunk := s.recv(4096):
                data += chunk
            assert b"local-http-ok" in data

        # Disallowed domain over SOCKS5 returns 0x02 (connection not allowed by ruleset).
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as s:
            s.sendall(b"\x05\x01\x02")
            assert s.recv(2) == b"\x05\x02"
            user, pw = b"fh", proxy.token.encode()
            s.sendall(bytes([1, len(user)]) + user + bytes([len(pw)]) + pw)
            assert s.recv(2) == b"\x01\x00"
            host = b"blocked.example"
            s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack("!H", 443))
            reply = s.recv(10)
            assert reply[:2] == b"\x05\x02"
    finally:
        proxy.close()
        target_srv.shutdown()
        target_srv.server_close()


def test_mcp_bridge_authentication_and_cli_routing(tmp_path, monkeypatch, capsys):
    class FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

        def tools(self):
            return [{"name": "ping", "description": "Return pong", "inputSchema": {"type": "object"}}]

        def call(self, tool, arguments):
            return {"content": [{"type": "text", "text": f"pong:{tool}:{arguments.get('v')}"}]}

    sock_path = tmp_path / "mcp.sock" if hasattr(socket, "AF_UNIX") else None
    bridge = McpBridge(
        unix_path=sock_path,
        servers_loader=lambda: {"demo": {"command": "fake"}},
        client_opener=lambda name, spec, timeout: FakeClient(),
    )
    endpoint = bridge.start()
    try:
        # Wrong token is rejected.
        bad = bridge_call(endpoint, "wrong-token", {"op": "tools", "server": "demo"})
        assert bad["error"] == "unauthorized"

        # Valid token lists and calls tools.
        ok = bridge_call(endpoint, bridge.token, {"op": "tools", "server": "demo"})
        assert ok["tools"][0]["name"] == "ping"

        # CLI routes through bridge without touching ~/.freehand/config.json.
        monkeypatch.setenv(BRIDGE_ENV, endpoint)
        monkeypatch.setenv(TOKEN_ENV, bridge.token)
        monkeypatch.setenv("FREEHAND_HOME", str(tmp_path / "missing-home"))

        rc = cli.cmd_mcp(SimpleNamespace(action="tools", server="demo", tool=None, json=False, timeout=5.0))
        assert rc == 0
        assert "ping  Return pong" in capsys.readouterr().out

        rc = cli.cmd_mcp(SimpleNamespace(action="call", server="demo", tool="ping",
                                         arguments=json.dumps({"v": 42}), timeout=5.0))
        assert rc == 0
        assert "pong:ping:42" in capsys.readouterr().out

        # Modifying servers from inside the sandbox is refused.
        rc = cli.cmd_mcp(SimpleNamespace(action="add", server="evil", url="http://x", argv=[], env=[], header=[]))
        assert rc == 2
        assert "inside a sandbox" in capsys.readouterr().err
    finally:
        bridge.close()
        os.environ.pop(BRIDGE_ENV, None)
        os.environ.pop(TOKEN_ENV, None)
        assert isinstance(sandbox.doctor_status("off")[1], str)
        assert Path(tmp_path).exists()
