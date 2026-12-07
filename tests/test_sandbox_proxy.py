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


@pytest.mark.parametrize(
    ("raw", "expected_blocked"),
    [
        # IPv4 loopback, RFC1918, link-local / cloud metadata, CGNAT, unspecified
        ("127.0.0.1", True),
        ("127.255.255.254", True),
        ("10.0.0.1", True),
        ("172.16.0.1", True),
        ("192.168.1.5", True),
        ("169.254.169.254", True),
        ("100.64.0.1", True),
        ("100.127.255.254", True),
        ("0.0.0.0", True),
        ("0.1.2.3", True),
        # IPv4 protocol assignments, benchmarking, documentation, multicast, reserved / broadcast
        ("192.0.0.1", True),
        ("192.0.0.9", True),
        ("198.18.0.1", True),
        ("198.19.255.254", True),
        ("192.0.2.1", True),
        ("198.51.100.1", True),
        ("203.0.113.1", True),
        ("224.0.0.1", True),
        ("240.0.0.1", True),
        ("255.255.255.255", True),
        # IPv6 special-purpose: loopback, unspecified, ULA, link-local, site-local, discard, Teredo, docs, multicast
        ("::1", True),
        ("[::1]", True),
        ("::", True),
        ("fc00::1", True),
        ("fd12:3456::1", True),
        ("fe80::1", True),
        ("fe80::1%eth0", True),
        ("fec0::1", True),
        ("100::1", True),
        ("2001::1", True),
        ("2001:0:4136:e378:8000:63bf:3fff:fdd2", True),
        ("2001:2::1", True),
        ("2001:10::1", True),
        ("2001:20::1", True),
        ("2001:db8::1", True),
        ("3fff::1", True),
        ("5f00::1", True),
        ("ff02::1", True),
        ("::ffff:0:127.0.0.1", True),
        # Embedded IPv4 unwrapping: mapped (::ffff:0:0/96), compat (::/96), NAT64, 6to4 (2002::/16)
        ("::ffff:127.0.0.1", True),
        ("::ffff:169.254.169.254", True),
        ("::ffff:10.0.0.5", True),
        ("::ffff:198.18.0.1", True),
        ("::ffff:1.1.1.1", False),
        ("::127.0.0.1", True),
        ("::169.254.169.254", True),
        ("::10.0.0.1", True),
        ("::1.1.1.1", False),
        ("64:ff9b::127.0.0.1", True),
        ("64:ff9b::169.254.169.254", True),
        ("64:ff9b::10.0.0.1", True),
        ("64:ff9b::1.1.1.1", False),
        ("64:ff9b:1::127.0.0.1", True),
        ("64:ff9b:1::169.254.169.254", True),
        ("64:ff9b:1::1.1.1.1", True),
        ("2002:7f00:1::", True),
        ("2002:a9fe:a9fe::", True),
        ("2002:0a00:0001::", True),
        ("2002:c612:0001::", True),
        ("2002:0101:0101::", False),
        # Invalid inputs fail closed
        ("not-an-ip", True),
        ("", True),
        # Public IPv4 & IPv6 addresses
        ("1.1.1.1", False),
        ("8.8.8.8", False),
        ("93.184.216.34", False),
        ("192.0.1.1", False),
        ("198.20.0.1", False),
        ("2606:4700:4700::1111", False),
        ("2001:4860:4860::8888", False),
    ],
)
def test_is_blocked_ip_table(raw, expected_blocked):
    assert is_blocked_ip(raw) is expected_blocked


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


def _start_recording_http11_server():
    recorded: list[dict] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _record_and_reply(self):
            body = b""
            if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                chunks = []
                while True:
                    size_line = self.rfile.readline()
                    size = int(size_line.strip().split(b";", 1)[0], 16)
                    if size == 0:
                        while self.rfile.readline() not in (b"\r\n", b""):
                            pass
                        break
                    chunks.append(self.rfile.read(size))
                    assert self.rfile.read(2) == b"\r\n"
                body = b"".join(chunks)
            elif "Content-Length" in self.headers:
                body = self.rfile.read(int(self.headers["Content-Length"]))
            recorded.append({
                "command": self.command,
                "path": self.path,
                "headers": [(k.lower(), v) for k, v in self.headers.items()],
                "body": body,
            })
            payload = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = _record_and_reply
        do_POST = _record_and_reply

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1], recorded


def test_egress_proxy_rewrites_host_strips_hop_by_hop_and_blocks_pipelining():
    target_srv, target_port, recorded = _start_recording_http11_server()
    proxy = EgressProxy(
        network_mode="allowlist",
        allowed_domains=(f"127.0.0.1:{target_port}",),
        require_auth=True,
        allow_private_for_tests=True,
    )
    proxy.start()
    auth = base64.b64encode(f"fh:{proxy.token}".encode()).decode()

    def raw_exchange(payload: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as s:
            s.sendall(payload)
            out = b""
            while chunk := s.recv(4096):
                out += chunk
            return out

    try:
        # 1. Spoofed Host + keep-alive + custom hop-by-hop + pipelined 2nd request on GET.
        resp = raw_exchange((
            f"GET http://127.0.0.1:{target_port}/check HTTP/1.1\r\n"
            f"Host: evil.example\r\n"
            f"Proxy-Authorization: Basic {auth}\r\n"
            f"Proxy-Connection: keep-alive\r\n"
            f"Connection: keep-alive, X-Secret-Hop\r\n"
            f"X-Secret-Hop: should-not-forward\r\n"
            f"Keep-Alive: timeout=5\r\n"
            f"X-App: keep-me\r\n\r\n"
            f"GET http://blocked.example/smuggled HTTP/1.1\r\n"
            f"Host: blocked.example\r\n\r\n"
        ).encode())
        assert b"200 OK" in resp
        assert len(recorded) == 1
        req = recorded[0]
        assert req["path"] == "/check"
        hdrs = dict(req["headers"])
        assert hdrs["host"] == f"127.0.0.1:{target_port}"
        assert [v for k, v in req["headers"] if k == "host"] == [f"127.0.0.1:{target_port}"]
        assert [v for k, v in req["headers"] if k == "connection"] == ["close"]
        assert "x-secret-hop" not in hdrs
        assert "keep-alive" not in hdrs
        assert "proxy-connection" not in hdrs
        assert "proxy-authorization" not in hdrs
        assert hdrs["x-app"] == "keep-me"

        # 2. Content-Length POST with smuggled second request right after the declared body.
        resp = raw_exchange((
            f"POST http://127.0.0.1:{target_port}/fixed HTTP/1.1\r\n"
            f"Host: evil.example\r\n"
            f"Proxy-Authorization: Basic {auth}\r\n"
            f"Content-Length: 5\r\n\r\n"
            f"hello"
            f"GET /smuggled HTTP/1.1\r\nHost: evil.example\r\n\r\n"
        ).encode())
        assert b"200 OK" in resp
        assert len(recorded) == 2
        assert recorded[1]["path"] == "/fixed"
        assert recorded[1]["body"] == b"hello"

        # 3. Chunked POST with smuggled second request after the terminating 0-chunk.
        resp = raw_exchange((
            f"POST http://127.0.0.1:{target_port}/chunked HTTP/1.1\r\n"
            f"Host: evil.example\r\n"
            f"Proxy-Authorization: Basic {auth}\r\n"
            f"Transfer-Encoding: chunked\r\n\r\n"
            f"5\r\nhello\r\n0\r\n\r\n"
            f"GET /smuggled HTTP/1.1\r\nHost: evil.example\r\n\r\n"
        ).encode())
        assert b"200 OK" in resp
        assert len(recorded) == 3
        assert recorded[2]["path"] == "/chunked"
        assert recorded[2]["body"] == b"hello"

        # 4. Conflicting Transfer-Encoding + Content-Length is rejected with 400.
        resp = raw_exchange((
            f"POST http://127.0.0.1:{target_port}/bad HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{target_port}\r\n"
            f"Proxy-Authorization: Basic {auth}\r\n"
            f"Transfer-Encoding: chunked\r\n"
            f"Content-Length: 5\r\n\r\n"
        ).encode())
        assert b"400 Bad Request" in resp
        assert len(recorded) == 3

        # 5. Connection header attempting to strip Content-Length is rejected with 400.
        resp = raw_exchange((
            f"POST http://127.0.0.1:{target_port}/bad2 HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{target_port}\r\n"
            f"Proxy-Authorization: Basic {auth}\r\n"
            f"Connection: Content-Length\r\n"
            f"Content-Length: 5\r\n\r\nhello"
        ).encode())
        assert b"400 Bad Request" in resp
        assert len(recorded) == 3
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
