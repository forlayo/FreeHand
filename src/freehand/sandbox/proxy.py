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
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_PORTS = frozenset({80, 443})
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_MAX_HEADER_BYTES = 32 * 1024
_IO_TIMEOUT_S = 30.0
_CONNECT_TIMEOUT_S = 15.0


def is_blocked_ip(raw: str) -> bool:
    """Return True if *raw* is a loopback, private, link-local, CGNAT, multicast, reserved, or unspecified IP."""
    try:
        addr = ipaddress.ip_address(raw.strip("[]"))
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if (addr.is_loopback or addr.is_private or addr.is_link_local or addr.is_multicast
            or addr.is_reserved or addr.is_unspecified):
        return True
    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT:
        return True
    return False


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
        if not lines:
            conn.close()
            return
        parts = lines[0].split(" ", 2)
        if len(parts) != 3:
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
        origin_path = parsed.path or "/"
        if parsed.query:
            origin_path += "?" + parsed.query
        forwarded = [f"{method} {origin_path} {version}"]
        for k, v in headers:
            if k.lower() in ("proxy-authorization", "proxy-connection"):
                continue
            forwarded.append(f"{k}: {v}")
        forwarded.append("Connection: close")
        upstream.sendall(("\r\n".join(forwarded) + "\r\n\r\n").encode("iso-8859-1") + remainder)
        _relay(conn, upstream)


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
