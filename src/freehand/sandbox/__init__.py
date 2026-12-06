"""OS-native command sandboxing for FreeHand.

FreeHand runs commands without approval prompts, so when a sandbox is enabled it is the enforcement boundary:
  - Linux: bubblewrap (namespaces) with pure-ctypes Landlock LSM fallback
  - macOS: Seatbelt (/usr/bin/sandbox-exec)
  - Network: blocked by default; `allowlist` and `full` route through a host-side HTTP/SOCKS5 proxy that blocks
    loopback, RFC1918, CGNAT, and cloud metadata addresses
  - MCP: host-side authenticated Unix-socket broker so `freehand mcp` works without exposing `~/.freehand/config.json`

Keeping policy declarative and process lifecycle behind SandboxBackend/RunningCommand leaves the design open to
future Windows (MXC / Restricted Token + Job Objects) and session-scoped microVM backends.
"""
from __future__ import annotations

import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

from freehand.runtime import auth, shellenv
from freehand.sandbox.backend import PosixProcess, RunningCommand, SandboxBackend, SandboxError
from freehand.sandbox.linux import BubblewrapBackend, LandlockBackend
from freehand.sandbox.macos import SeatbeltBackend
from freehand.sandbox.mcp_bridge import BRIDGE_ENV, TOKEN_ENV, McpBridge, bridge_call
from freehand.sandbox.policy import (
    BACKENDS,
    MODES,
    NETWORK_MODES,
    SandboxConfig,
    SandboxPolicy,
    build_policy,
    merge_overrides,
    parse_config,
    validate,
)
from freehand.sandbox.proxy import EgressProxy

__all__ = [
    "BACKENDS", "BRIDGE_ENV", "MODES", "NETWORK_MODES", "TOKEN_ENV",
    "BubblewrapBackend", "EgressProxy", "LandlockBackend", "McpBridge", "PosixProcess",
    "RunningCommand", "SandboxBackend", "SandboxConfig", "SandboxError", "SandboxPolicy",
    "SandboxSession", "SeatbeltBackend", "attach", "bridge_call", "build_policy",
    "detect_backends", "doctor_status", "merge_overrides", "parse_config", "select_backend",
    "validate",
]


def _all_backends() -> dict[str, SandboxBackend]:
    return {
        "seatbelt": SeatbeltBackend(),
        "bwrap": BubblewrapBackend(),
        "landlock": LandlockBackend(),
    }


def detect_backends() -> list[tuple[str, bool, str]]:
    """Probe every OS-native backend on this host for diagnostics (`freehand doctor`)."""
    order = ("seatbelt",) if sys.platform == "darwin" else ("bwrap", "landlock") if sys.platform == "linux" else ()
    backends = _all_backends()
    return [(name, *backends[name].available()) for name in order]


def select_backend(preferred: str = "auto") -> SandboxBackend:
    """Select an available backend or raise SandboxError (fail closed; never silently run unsandboxed)."""
    backends = _all_backends()
    if preferred != "auto":
        backend = backends.get(preferred)
        if backend is None:
            raise SandboxError(f"unknown sandbox backend {preferred!r}")
        ok, detail = backend.available()
        if not ok:
            raise SandboxError(f"sandbox backend {preferred!r} is not available: {detail}")
        return backend
    if sys.platform == "darwin":
        order = ("seatbelt",)
    elif sys.platform == "linux":
        order = ("bwrap", "landlock")
    else:
        raise SandboxError(f"no native sandbox backend is available on {sys.platform} yet")
    reasons: list[str] = []
    for name in order:
        ok, detail = backends[name].available()
        if ok:
            return backends[name]
        reasons.append(f"{name}: {detail}")
    raise SandboxError("no working sandbox backend found (" + "; ".join(reasons) + ")")


def doctor_status(raw_config: Any = None) -> tuple[bool | None, str]:
    """Summarize host sandbox readiness and configured mode for `freehand doctor`."""
    try:
        cfg = parse_config(raw_config)
    except ValueError as exc:
        return False, f"invalid config ({exc})"
    probed = detect_backends()
    available = [f"{name} ({detail})" for name, ok, detail in probed if ok]
    unavailable = [f"{name}: {detail}" for name, ok, detail in probed if not ok]
    if available:
        summary = ", ".join(available)
        mode_note = f"mode={cfg.mode}, network={cfg.network}" if cfg.enabled() else "mode=off (opt-in via --sandbox)"
        return True, f"{mode_note}; available: {summary}"
    hint = "; ".join(unavailable) or f"unsupported platform {sys.platform}"
    return (False if cfg.enabled() else None), f"mode={cfg.mode}; no backend available ({hint})"


class SandboxSession:
    """Owns one session's sandbox runtime: temp dir, host egress proxy, MCP bridge, and backend lifecycle."""

    def __init__(self, config: SandboxConfig, *, workdir: Path, session_dir: Path | None = None,
                 freehand_home: Path | None = None, backend: SandboxBackend | None = None,
                 has_mcp_servers: bool = False, strip_env_secrets: bool = True) -> None:
        self.config = config
        self.workdir = Path(workdir).resolve()
        self.session_dir = Path(session_dir).resolve() if session_dir is not None else None
        self.freehand_home = Path(freehand_home).resolve() if freehand_home is not None else auth.home().resolve()
        self.backend = backend or select_backend(config.backend)
        self._has_mcp = has_mcp_servers
        self._strip_env_secrets = strip_env_secrets and not config.allow_env_secrets
        self._tmpdir = Path(tempfile.mkdtemp(prefix="fh-sbx-"))
        self._bridge_dir = Path(tempfile.mkdtemp(prefix="fh-brg-"))
        os.chmod(self._tmpdir, 0o700)
        os.chmod(self._bridge_dir, 0o700)
        self.policy = build_policy(
            config,
            workdir=self.workdir,
            session_dir=self.session_dir,
            freehand_home=self.freehand_home,
            tmpdir=self._tmpdir,
        )
        self.proxy: EgressProxy | None = None
        self.mcp_bridge: McpBridge | None = None
        self._closed = False
        try:
            self.backend.start(self.policy)
            if self.policy.network != "off":
                use_unix = self.backend.name == "bwrap" and hasattr(os, "uname")
                unix_path = (self._bridge_dir / "proxy.sock") if use_unix else None
                self.proxy = EgressProxy(
                    network_mode=self.policy.network,
                    allowed_domains=self.policy.allowed_domains,
                    unix_path=unix_path,
                    require_auth=True,
                )
                self.proxy.start()
            if self._has_mcp:
                mcp_sock = self._bridge_dir / "mcp.sock"
                self.mcp_bridge = McpBridge(unix_path=mcp_sock)
                self.mcp_bridge.start()
        except BaseException:
            self.close()
            raise
        atexit.register(self.close)

    def run_command(self, command: str, cwd: str, env: dict[str, str], stdout_file: Any) -> RunningCommand:
        """Agent.bash_runner callback: scrub secrets, wire bridge env, and spawn inside the backend."""
        if self._closed:
            raise SandboxError("sandbox session is already closed")
        child_env = dict(env)
        if self._strip_env_secrets:
            child_env = shellenv.filter_env(child_env, {"ignore_default_excludes": False})
        if self.session_dir is not None:
            child_env["FREEHAND_SESSION"] = str(self.session_dir)
        # Clear inherited host proxy vars so sandboxed commands cannot bypass or confuse our proxy.
        for key in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
            child_env.pop(key, None)
        if self.mcp_bridge is not None:
            child_env[BRIDGE_ENV] = self.mcp_bridge.endpoint
            child_env[TOKEN_ENV] = self.mcp_bridge.token
        return self.backend.spawn(
            command,
            Path(cwd),
            child_env,
            stdout_file,
            self.policy,
            proxy_endpoint=self.proxy.endpoint if self.proxy is not None else None,
            proxy_token=self.proxy.token if self.proxy is not None else None,
            mcp_socket=self.mcp_bridge.socket_path if self.mcp_bridge is not None else None,
        )

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for resource in (self.proxy, self.mcp_bridge, self.backend):
            if resource is not None:
                try:
                    resource.close()
                except Exception:  # noqa: BLE001
                    pass
        for folder in (self._bridge_dir, self._tmpdir):
            shutil.rmtree(folder, ignore_errors=True)


def attach(agent: Any, session_dir: Path, cwd: Path, raw_config: Any = None) -> SandboxSession | None:
    """Attach a SandboxSession to *agent* if sandboxing is enabled. Returns None when mode is `off`."""
    from freehand import mcp, session as sess
    settings = sess.load_settings()
    if raw_config is None:
        raw_config = agent.cfg.get("sandbox")
    if raw_config is None:
        raw_config = settings.get("sandbox")
    config = parse_config(raw_config)
    if not config.enabled():
        agent.bash_runner = None
        return None
    has_explicit_env_policy = bool(agent.cfg.get("shell_environment_policy"))
    sbx = SandboxSession(
        config,
        workdir=Path(agent.cfg.get("workdir") or cwd),
        session_dir=session_dir,
        has_mcp_servers=bool(mcp.servers(settings)),
        strip_env_secrets=not has_explicit_env_policy,
    )
    agent.bash_runner = sbx.run_command
    return sbx
