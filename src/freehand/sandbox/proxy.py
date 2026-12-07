"""Host-side HTTP/HTTPS CONNECT and SOCKS5 egress proxy for sandboxed commands.

Sandboxed processes run without direct external networking. When network mode is `allowlist` or `full`, traffic flows
through this stdlib-only proxy on the host, which enforces domain rules and blocks loopback, RFC1918 private networks,
CGNAT, link-local / cloud metadata addresses (169.254.169.254), and DNS-rebinding TOCTOU by connecting directly to the
verified IP address.
"""
from __future__ import annotations

import base64
import hmac
import ipaddress
import os
import secrets
import select
import socket
import struct
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_PORTS = frozenset({80, 443})
_MAX_HEADER_BYTES = 32 * 1024
_IO_TIMEOUT_S = 30.0
_CONNECT_TIMEOUT_S = 15.0

# Explicit CIDR tables keep SSRF blocking identical across Python patch releases instead of
# depending on stdlib ipaddress.is_private / is_reserved changes.
_BLOCKED_V4 = (
    ipaddress.IPv4Network("0.0.0.0/8"),         # Unspecified / "this network" (RFC 1122)
    ipaddress.IPv4Network("10.0.0.0/8"),        # Private-Use (RFC 1918)
    ipaddress.IPv4Network("100.64.0.0/10"),     # Shared Address Space / CGNAT (RFC 6598)
    ipaddress.IPv4Network("127.0.0.0/8"),       # Loopback (RFC 1122)
    ipaddress.IPv4Network("169.254.0.0/16"),    # Link-Local / cloud metadata (RFC 3927)
    ipaddress.IPv4Network("172.16.0.0/12"),     # Private-Use (RFC 1918)
    ipaddress.IPv4Network("192.0.0.0/24"),      # IETF Protocol Assignments (RFC 6890)
    ipaddress.IPv4Network("192.0.2.0/24"),      # Documentation TEST-NET-1 (RFC 5737)
    ipaddress.IPv4Network("192.168.0.0/16"),    # Private-Use (RFC 1918)
    ipaddress.IPv4Network("198.18.0.0/15"),     # Benchmarking (RFC 2544)
    ipaddress.IPv4Network("198.51.100.0/24"),   # Documentation TEST-NET-2 (RFC 5737)
    ipaddress.IPv4Network("203.0.113.0/24"),    # Documentation TEST-NET-3 (RFC 5737)
    ipaddress.IPv4Network("224.0.0.0/4"),       # Multicast (RFC 5771)
    ipaddress.IPv4Network("240.0.0.0/4"),       # Reserved + 255.255.255.255 broadcast (RFC 1112)
)

_V6_MAPPED = ipaddress.IPv6Network("::ffff:0:0/96")
_V6_COMPAT = ipaddress.IPv6Network("::/96")
_V6_NAT64_WKP = ipaddress.IPv6Network("64:ff9b::/96")
_V6_6TO4 = ipaddress.IPv6Network("2002::/16")

_BLOCKED_V6 = (
    ipaddress.IPv6Network("::ffff:0:0:0/96"),   # IPv4-translated (RFC 2765)
    ipaddress.IPv6Network("64:ff9b:1::/48"),    # Local-use NAT64 (RFC 8215)
    ipaddress.IPv6Network("100::/64"),          # Discard-only (RFC 6666)
    ipaddress.IPv6Network("2001::/32"),         # Teredo (RFC 4380)
    ipaddress.IPv6Network("2001:2::/48"),       # Benchmarking (RFC 5180)
    ipaddress.IPv6Network("2001:10::/28"),      # Deprecated ORCHID (RFC 4843)
    ipaddress.IPv6Network("2001:20::/28"),      # ORCHIDv2 (RFC 7343)
    ipaddress.IPv6Network("2001:db8::/32"),     # Documentation (RFC 3849)
    ipaddress.IPv6Network("3fff::/20"),         # Documentation (RFC 9637)
    ipaddress.IPv6Network("5f00::/16"),         # SRv6 SIDs (RFC 9602)
    ipaddress.IPv6Network("fc00::/7"),          # Unique-local (RFC 4193)
    ipaddress.IPv6Network("fe80::/10"),         # Link-local (RFC 4291)
    ipaddress.IPv6Network("fec0::/10"),         # Deprecated site-local (RFC 3879)
    ipaddress.IPv6Network("ff00::/8"),          # Multicast (RFC 4291)
)


def _is_blocked_v4(addr: ipaddress.IPv4Address) -> bool:
    return any(addr in net for net in _BLOCKED_V4)


def is_blocked_ip(raw: str) -> bool:
    """Return True if *raw* is a non-public, special-purpose, or embedded-private IP address."""
    try:
        addr = ipaddress.ip_address(raw.strip().strip("[]"))
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv4Address):
        return _is_blocked_v4(addr)
    if addr in _V6_MAPPED or addr in _V6_COMPAT or addr in _V6_NAT64_WKP:
        return _is_blocked_v4(ipaddress.IPv4Address(addr.packed[12:16]))
    if addr in _V6_6TO4:
        return _is_blocked_v4(ipaddress.IPv4Address(addr.packed[2:6]))
    return any(addr in net for net in _BLOCKED_V6)


def _normalize_host(host: str) -> str:
    return host.strip().strip("[]").rstrip(".").lower()


def domain_allowed(host: str, port: int, network_mode: str, allowed_domains: tuple[str, ...]) -> bool:
    """Check whether (*host*, *port*) is permitted under *network_mode* and *allowed_domains*."""
    norm = _normalize_host(host)
    if not norm or port < 1 or port > 65535:
        return False
    if network_mode == "off":
        return False
    if network_mode == "full":
        return True
    if network_mode != "allowlist":
        return False
    for entry in allowed_domains:
        pattern = entry.strip().lower()
        if not pattern:
            continue
        req_port: int | None = None
        if ":" in pattern and not pattern.startswith("["):
            pat_host, _, port_str = pattern.rpartition(":")
            if port_str.isdigit():
                pattern = pat_host
                req_port = int(port_str)
        pattern = _normalize_host(pattern)
        if req_port is not None and port != req_port:
            continue
        if req_port is None and port not in DEFAULT_PORTS:
            continue
        if pattern.startswith("*."):
            suffix = pattern[2:]
            if norm == suffix or norm.endswith("." + suffix):
                return True
        elif norm == pattern:
            return True
    return False


def connect_verified(host: str, port: int, *, timeout: float = _CONNECT_TIMEOUT_S,
                     allow_private: bool = False) -> socket.socket:
    """Resolve *host*, verify every returned IP is public (unless *allow_private*), and connect to the verified IP."""
    norm = _normalize_host(host)
    try:
        infos = socket.getaddrinfo(norm, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise PermissionError(f"DNS lookup failed for {host}: {exc}") from None
    if not infos:
        raise PermissionError(f"no addresses resolved for {host}")
    if not allow_private:
        for _, _, _, _, sockaddr in infos:
            ip = str(sockaddr[0])
            if is_blocked_ip(ip):
                raise PermissionError(f"blocked target address {ip} for {host}")
    last_exc: OSError | None = None
    for family, socktype, proto, _, sockaddr in infos:
        sock = socket.socket(family, socktype, proto)
        sock.settimeout(timeout)
        try:
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_exc = exc
            sock.close()
    raise OSError(f"could not connect to {host}:{port}: {last_exc}")


def _relay(a: socket.socket, b: socket.socket) -> None:
    """Bidirectionally copy bytes between sockets *a* and *b* until both sides finish."""
    sockets = [a, b]
    try:
        while sockets:
            readable, _, _ = select.select(sockets, [], [], 5.0)
            for src in readable:
                dst = b if src is a else a
                try:
                    data = src.recv(65536)
                except OSError:
                    data = b""
                if not data:
                    sockets.remove(src)
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        return
                    continue
                try:
                    dst.sendall(data)
                except OSError:
                    return
    finally:
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass


def _parse_http_framing(headers: list[tuple[str, str]]) -> tuple[bool, int]:
    """Validate HTTP/1.x body framing headers and return (is_chunked, content_length)."""
    te_vals: list[str] = []
    cl_vals: list[int] = []
    for k, v in headers:
        kl = k.lower()
        if kl == "transfer-encoding":
            for part in v.split(","):
                tok = part.strip().lower()
                if tok:
                    te_vals.append(tok)
        elif kl == "content-length":
            parts = [p.strip() for p in v.split(",")]
            if not parts or any(not p.isascii() or not p.isdigit() for p in parts):
                raise ValueError("invalid Content-Length")
            cl_vals.extend(int(p) for p in parts)
    if te_vals and cl_vals:
        raise ValueError("conflicting Transfer-Encoding and Content-Length")
    if te_vals:
        if te_vals != ["chunked"]:
            raise ValueError("unsupported Transfer-Encoding")
        return True, 0
    if cl_vals:
        if len(set(cl_vals)) != 1:
            raise ValueError("conflicting Content-Length values")
        return False, cl_vals[0]
    return False, 0


def _drain_upstream(conn: socket.socket, upstream: socket.socket) -> None:
    """Copy the single upstream response back to *conn* without reading further client requests."""
    while True:
        data = upstream.recv(65536)
        if not data:
            return
        conn.sendall(data)


def _relay_http_fixed(conn: socket.socket, upstream: socket.socket, remainder: bytes, content_length: int) -> None:
    """Forward at most *content_length* request body bytes, then relay only the single upstream response."""
    upstream.settimeout(_IO_TIMEOUT_S)
    try:
        remaining = content_length
        if remaining > 0 and remainder:
            take = remainder[:remaining]
            upstream.sendall(take)
            remaining -= len(take)

        idle_since = time.monotonic()
        while remaining > 0:
            readable, _, _ = select.select([conn, upstream], [], [], 1.0)
            if not readable:
                if time.monotonic() - idle_since >= _IO_TIMEOUT_S:
                    return
                continue
            idle_since = time.monotonic()
            if upstream in readable:
                data = upstream.recv(65536)
                if not data:
                    return
                conn.sendall(data)
            if conn in readable:
                data = conn.recv(min(65536, remaining))
                if not data:
                    break
                upstream.sendall(data)
                remaining -= len(data)

        _drain_upstream(conn, upstream)
    except OSError:
        pass
    finally:
        for s in (conn, upstream):
            try:
                s.close()
            except OSError:
                pass


def _relay_http_chunked(conn: socket.socket, upstream: socket.socket, remainder: bytes) -> None:
    """Forward exactly one chunked HTTP request body, then relay only the single upstream response."""
    upstream.settimeout(_IO_TIMEOUT_S)
    buf = bytearray(remainder)
    state = "size"
    need = 0
    trailer_bytes = 0

    def fill() -> bool:
        idle_since = time.monotonic()
        while True:
            readable, _, _ = select.select([conn, upstream], [], [], 1.0)
            if not readable:
                if time.monotonic() - idle_since >= _IO_TIMEOUT_S:
                    return False
                continue
            idle_since = time.monotonic()
            if upstream in readable:
                data = upstream.recv(65536)
                if not data:
                    return False
                conn.sendall(data)
            if conn in readable:
                chunk = conn.recv(65536)
                if not chunk:
                    return False
                buf.extend(chunk)
                return True

    try:
        while state != "done":
            if state == "size":
                idx = buf.find(b"\r\n")
                if idx == -1:
                    if len(buf) > 4096 or not fill():
                        return
                    continue
                line = bytes(buf[:idx])
                del buf[:idx + 2]
                size_tok = line.split(b";", 1)[0].strip()
                try:
                    chunk_size = int(size_tok, 16)
                except ValueError:
                    return
                if chunk_size < 0:
                    return
                upstream.sendall(line + b"\r\n")
                if chunk_size == 0:
                    state = "trailer"
                else:
                    need = chunk_size
                    state = "data"
            elif state == "data":
                if not buf:
                    if not fill():
                        return
                    continue
                take = bytes(buf[:need])
                del buf[:len(take)]
                upstream.sendall(take)
                need -= len(take)
                if need == 0:
                    state = "data_crlf"
            elif state == "data_crlf":
                if len(buf) < 2:
                    if not fill():
                        return
                    continue
                if buf[:2] != b"\r\n":
                    return
                del buf[:2]
                upstream.sendall(b"\r\n")
                state = "size"
            elif state == "trailer":
                idx = buf.find(b"\r\n")
                if idx == -1:
                    if trailer_bytes + len(buf) > _MAX_HEADER_BYTES or not fill():
                        return
                    continue
                line = bytes(buf[:idx])
                del buf[:idx + 2]
                trailer_bytes += len(line) + 2
                if trailer_bytes > _MAX_HEADER_BYTES:
                    return
                upstream.sendall(line + b"\r\n")
                if not line:
                    state = "done"

        _drain_upstream(conn, upstream)
    except OSError:
        pass
    finally:
        for s in (conn, upstream):
            try:
                s.close()
            except OSError:
                pass


class EgressProxy:
    """Host-side HTTP/HTTPS CONNECT + SOCKS5 proxy listening on a Unix socket or loopback port."""

    def __init__(self, *, network_mode: str, allowed_domains: tuple[str, ...] = (),
                 unix_path: Path | None = None, require_auth: bool = True,
                 allow_private_for_tests: bool = False) -> None:
        self.network_mode = network_mode
        self.allowed_domains = allowed_domains
        self.unix_path = unix_path
        self.require_auth = require_auth
        self.token = secrets.token_hex(16)
        self._allow_private = allow_private_for_tests
        self._sock: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.port: int | None = None
        self.endpoint: str = ""

    def start(self) -> str:
        """Bind and start serving in a background daemon thread. Returns the endpoint string."""
        if self.unix_path is not None and hasattr(socket, "AF_UNIX"):
            self.unix_path.parent.mkdir(parents=True, exist_ok=True)
            self.unix_path.unlink(missing_ok=True)
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            old_umask = os.umask(0o177) if hasattr(os, "umask") else None
            try:
                srv.bind(str(self.unix_path))
                if hasattr(os, "chmod"):
                    os.chmod(self.unix_path, 0o600)
            finally:
                if old_umask is not None:
                    os.umask(old_umask)
            self.endpoint = f"unix://{self.unix_path}"
        else:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            self.port = int(srv.getsockname()[1])
            self.endpoint = f"http://fh:{self.token}@127.0.0.1:{self.port}"
        srv.listen(64)
        srv.settimeout(0.5)
        self._sock = srv
        self._thread = threading.Thread(target=self._accept_loop, name="freehand-sandbox-proxy", daemon=True)
        self._thread.start()
        return self.endpoint

    def close(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self.unix_path is not None:
            try:
                self.unix_path.unlink(missing_ok=True)
            except OSError:
                pass

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _check_token(self, user: str, password: str) -> bool:
        return hmac.compare_digest(user, "fh") and hmac.compare_digest(password, self.token)

    def _handle_client(self, conn: socket.socket) -> None:
        conn.settimeout(_IO_TIMEOUT_S)
        try:
            first = conn.recv(1, socket.MSG_PEEK)
            if not first:
                conn.close()
                return
            if first == b"\x05":
                self._handle_socks5(conn)
            else:
                self._handle_http(conn)
        except Exception:  # noqa: BLE001
            try:
                conn.close()
            except OSError:
                pass

    def _recv_exact(self, conn: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise EOFError("unexpected EOF")
            buf.extend(chunk)
        return bytes(buf)

    def _handle_socks5(self, conn: socket.socket) -> None:
        ver, nmethods = struct.unpack("!BB", self._recv_exact(conn, 2))
        if ver != 5:
            conn.close()
            return
        methods = self._recv_exact(conn, nmethods)
        if self.require_auth:
            if 0x02 not in methods:
                conn.sendall(b"\x05\xff")
                conn.close()
                return
            conn.sendall(b"\x05\x02")
            aver, ulen = struct.unpack("!BB", self._recv_exact(conn, 2))
            if aver != 1:
                conn.sendall(b"\x01\x01")
                conn.close()
                return
            user = self._recv_exact(conn, ulen).decode("utf-8", "replace")
            plen = self._recv_exact(conn, 1)[0]
            passwd = self._recv_exact(conn, plen).decode("utf-8", "replace")
            if not self._check_token(user, passwd):
                conn.sendall(b"\x01\x01")
                conn.close()
                return
            conn.sendall(b"\x01\x00")
        else:
            if 0x00 not in methods:
                conn.sendall(b"\x05\xff")
                conn.close()
                return
            conn.sendall(b"\x05\x00")

        ver, cmd, _, atyp = struct.unpack("!BBBB", self._recv_exact(conn, 4))
        if ver != 5 or cmd != 1:
            conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            conn.close()
            return
        if atyp == 1:
            host = socket.inet_ntop(socket.AF_INET, self._recv_exact(conn, 4))
        elif atyp == 3:
            dlen = self._recv_exact(conn, 1)[0]
            host = self._recv_exact(conn, dlen).decode("utf-8", "replace")
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, self._recv_exact(conn, 16))
        else:
            conn.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            conn.close()
            return
        port = struct.unpack("!H", self._recv_exact(conn, 2))[0]

        if not domain_allowed(host, port, self.network_mode, self.allowed_domains):
            conn.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
            conn.close()
            return
        try:
            upstream = connect_verified(host, port, allow_private=self._allow_private)
        except PermissionError:
            conn.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
            conn.close()
            return
        except OSError:
            conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            conn.close()
            return
        conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        _relay(conn, upstream)

    def _http_auth_ok(self, headers: list[tuple[str, str]]) -> bool:
        if not self.require_auth:
            return True
        for k, v in headers:
            if k.lower() == "proxy-authorization":
                scheme, _, payload = v.strip().partition(" ")
                if scheme.lower() != "basic":
                    return False
                try:
                    decoded = base64.b64decode(payload.strip()).decode("utf-8")
                except Exception:  # noqa: BLE001
                    return False
                user, sep, passwd = decoded.partition(":")
                return bool(sep) and self._check_token(user, passwd)
        return False

    def _handle_http(self, conn: socket.socket) -> None:
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                conn.close()
                return
            buf.extend(chunk)
            if len(buf) > _MAX_HEADER_BYTES:
                conn.sendall(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")
                conn.close()
                return
        head_bytes, _, remainder = bytes(buf).partition(b"\r\n\r\n")
        lines = head_bytes.decode("iso-8859-1").split("\r\n")
        if not lines or any("\r" in ln or "\n" in ln for ln in lines):
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            conn.close()
            return
        parts = lines[0].split(" ", 2)
        if len(parts) != 3 or parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            conn.close()
            return
        method, target, version = parts
        headers: list[tuple[str, str]] = []
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers.append((k.strip(), v.strip()))

        if not self._http_auth_ok(headers):
            conn.sendall(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                b"Proxy-Authenticate: Basic realm=freehand\r\n\r\n"
            )
            conn.close()
            return

        if method.upper() == "CONNECT":
            host, sep, port_str = target.rpartition(":")
            if not sep or not port_str.isdigit():
                conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                conn.close()
                return
            port = int(port_str)
            if not domain_allowed(host, port, self.network_mode, self.allowed_domains):
                conn.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\nBlocked by Freehand sandbox network policy\n")
                conn.close()
                return
            try:
                upstream = connect_verified(host, port, allow_private=self._allow_private)
            except PermissionError as exc:
                conn.sendall(f"HTTP/1.1 403 Forbidden\r\n\r\n{exc}\n".encode("utf-8"))
                conn.close()
                return
            except OSError as exc:
                conn.sendall(f"HTTP/1.1 502 Bad Gateway\r\n\r\n{exc}\n".encode("utf-8"))
                conn.close()
                return
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if remainder:
                upstream.sendall(remainder)
            _relay(conn, upstream)
            return

        parsed = urlsplit(target)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if not host or parsed.scheme not in ("http", "https"):
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            conn.close()
            return
        hop_by_hop = {
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "proxy-connection",
            "te",
            "upgrade",
        }
        for k, v in headers:
            if k.lower() in ("connection", "proxy-connection"):
                for token in v.split(","):
                    tok = token.strip().lower()
                    if tok:
                        hop_by_hop.add(tok)
        if "content-length" in hop_by_hop or "transfer-encoding" in hop_by_hop:
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            conn.close()
            return
        try:
            is_chunked, content_length = _parse_http_framing(headers)
        except ValueError:
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            conn.close()
            return
        if not domain_allowed(host, port, self.network_mode, self.allowed_domains):
            conn.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\nBlocked by Freehand sandbox network policy\n")
            conn.close()
            return
        try:
            upstream = connect_verified(host, port, allow_private=self._allow_private)
        except PermissionError as exc:
            conn.sendall(f"HTTP/1.1 403 Forbidden\r\n\r\n{exc}\n".encode("utf-8"))
            conn.close()
            return
        except OSError as exc:
            conn.sendall(f"HTTP/1.1 502 Bad Gateway\r\n\r\n{exc}\n".encode("utf-8"))
            conn.close()
            return
        default_port = 443 if parsed.scheme == "https" else 80
        host_literal = f"[{host}]" if ":" in host else host
        host_header = host_literal if port == default_port else f"{host_literal}:{port}"
        origin_path = parsed.path or "/"
        if parsed.query:
            origin_path += "?" + parsed.query
        forwarded = [f"{method} {origin_path} {version}", f"Host: {host_header}"]
        for k, v in headers:
            kl = k.lower()
            if kl == "host" or kl in hop_by_hop:
                continue
            forwarded.append(f"{k}: {v}")
        forwarded.append("Connection: close")
        upstream.sendall(("\r\n".join(forwarded) + "\r\n\r\n").encode("iso-8859-1"))
        if is_chunked:
            _relay_http_chunked(conn, upstream, remainder)
        else:
            _relay_http_fixed(conn, upstream, remainder, content_length)


def run_local_forwarder(unix_path: str) -> tuple[int, threading.Event]:
    """Inside an unshared network namespace, forward local 127.0.0.1:<port> connections to the host Unix proxy."""
    stop = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = int(srv.getsockname()[1])
    srv.listen(64)
    srv.settimeout(0.5)

    def serve() -> None:
        try:
            while not stop.is_set():
                try:
                    client, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break

                def pipe(c: socket.socket) -> None:
                    try:
                        u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        u.connect(unix_path)
                    except OSError:
                        c.close()
                        return
                    _relay(c, u)

                threading.Thread(target=pipe, args=(client,), daemon=True).start()
        finally:
            srv.close()

    threading.Thread(target=serve, name="freehand-proxy-fwd", daemon=True).start()
    return port, stop
