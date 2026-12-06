"""Host-side MCP broker for sandboxed bash commands.

Sandboxed commands cannot read ~/.freehand/config.json or host secrets, nor reach external networks directly. When MCP
servers are configured, the host starts an authenticated McpBridge on a private Unix socket (or loopback fallback) and
passes FREEHAND_MCP_BRIDGE + FREEHAND_MCP_TOKEN into the sandbox. `freehand mcp tools/call` routes through this bridge
so MCP keeps working without leaking host credentials into the sandbox.
"""
from __future__ import annotations

import hmac
import json
import os
import secrets
import socket
import threading
from pathlib import Path
from typing import Any, Callable

BRIDGE_ENV = "FREEHAND_MCP_BRIDGE"
TOKEN_ENV = "FREEHAND_MCP_TOKEN"
_MAX_MSG_BYTES = 16 * 1024 * 1024


def _read_line(conn: socket.socket) -> bytes:
    buf = bytearray()
    while not buf.endswith(b"\n"):
        chunk = conn.recv(65536)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > _MAX_MSG_BYTES:
            raise ValueError("MCP bridge message exceeded maximum size")
    return bytes(buf)


def bridge_call(endpoint: str, token: str, payload: dict[str, Any], timeout: float = 120.0) -> dict[str, Any]:
    """Send one authenticated request to *endpoint* (unix://path or tcp://host:port) and return the JSON reply."""
    if endpoint.startswith("unix://"):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        target: Any = endpoint[len("unix://"):]
    elif endpoint.startswith("tcp://"):
        host, _, port_str = endpoint[len("tcp://"):].rpartition(":")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        target = (host, int(port_str))
    else:
        raise ValueError(f"unsupported MCP bridge endpoint: {endpoint}")
    with sock:
        sock.settimeout(timeout)
        sock.connect(target)
        body = json.dumps({"token": token, **payload}, ensure_ascii=False) + "\n"
        sock.sendall(body.encode("utf-8"))
        sock.shutdown(socket.SHUT_WR)
        raw = _read_line(sock).decode("utf-8", "replace").strip()
    if not raw:
        raise RuntimeError("MCP sandbox bridge closed without answering")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise RuntimeError("MCP sandbox bridge returned an invalid response")
    return data


class McpBridge:
    """Host-side authenticated socket server executing configured MCP calls outside the sandbox."""

    def __init__(self, *, unix_path: Path | None = None,
                 servers_loader: Callable[[], dict[str, dict[str, Any]]] | None = None,
                 client_opener: Callable[[str, dict[str, Any], float], Any] | None = None) -> None:
        self.unix_path = unix_path
        self.token = secrets.token_hex(16)
        self._servers_loader = servers_loader
        self._client_opener = client_opener
        self._sock: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.endpoint: str = ""
        self.socket_path: Path | None = None

    def start(self) -> str:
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
            self.socket_path = self.unix_path
            self.endpoint = f"unix://{self.unix_path}"
        else:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            port = int(srv.getsockname()[1])
            self.endpoint = f"tcp://127.0.0.1:{port}"
        srv.listen(16)
        srv.settimeout(0.5)
        self._sock = srv
        self._thread = threading.Thread(target=self._accept_loop, name="freehand-mcp-bridge", daemon=True)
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
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _load_servers(self) -> dict[str, dict[str, Any]]:
        if self._servers_loader is not None:
            return self._servers_loader()
        from freehand import mcp, session
        return mcp.servers(session.load_settings())

    def _open_client(self, name: str, spec: dict[str, Any], timeout: float) -> Any:
        if self._client_opener is not None:
            return self._client_opener(name, spec, timeout)
        from freehand import mcp
        return mcp.open_client(name, spec, timeout=timeout)

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(30.0)
            try:
                raw = _read_line(conn).decode("utf-8", "replace").strip()
                req = json.loads(raw or "{}")
                if not isinstance(req, dict):
                    reply: dict[str, Any] = {"error": "invalid request"}
                elif not hmac.compare_digest(str(req.get("token") or ""), self.token):
                    reply = {"error": "unauthorized"}
                else:
                    reply = self._dispatch(req)
            except Exception as exc:  # noqa: BLE001
                reply = {"error": str(exc) or exc.__class__.__name__}
            try:
                conn.sendall((json.dumps(reply, ensure_ascii=False) + "\n").encode("utf-8"))
            except OSError:
                pass

    def _dispatch(self, req: dict[str, Any]) -> dict[str, Any]:
        op = str(req.get("op") or "")
        server = str(req.get("server") or "")
        timeout = max(1.0, min(float(req.get("timeout") or 120.0), 600.0))
        known = self._load_servers()
        if op == "list":
            return {"servers": sorted(known)}
        spec = known.get(server)
        if spec is None:
            hint = f"; there are: {', '.join(known)}." if known else "; none is set up."
            return {"error": f"No MCP server is called {server!r}{hint}", "code": "not_found"}
        with self._open_client(server, spec, timeout) as client:
            if op == "tools":
                return {"tools": client.tools()}
            if op == "call":
                tool = str(req.get("tool") or "")
                arguments = req.get("arguments")
                if not isinstance(arguments, dict):
                    return {"error": "arguments must be a JSON object"}
                return {"result": client.call(tool, arguments)}
        return {"error": f"unknown op {op!r}"}
