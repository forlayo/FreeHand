"""macOS Seatbelt sandbox backend using /usr/bin/sandbox-exec and dynamically generated SBPL profiles."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from freehand.sandbox.backend import PosixProcess, RunningCommand, SandboxBackend, SandboxError
from freehand.sandbox.policy import SESSION_READONLY_NAMES, SandboxPolicy

SANDBOX_EXEC = "/usr/bin/sandbox-exec"


def _sbpl_quote(value: str) -> str:
    """Safely quote a string literal for Seatbelt Profile Language (SBPL)."""
    if any(ord(c) < 32 for c in value):
        raise SandboxError(f"invalid control character in sandbox path: {value!r}")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _sbpl_regex(pattern: str) -> str:
    if any(ord(c) < 32 for c in pattern):
        raise SandboxError(f"invalid control character in sandbox regex: {pattern!r}")
    escaped = pattern.replace("\\", "\\\\").replace('"', '\\"')
    return f'#"{escaped}"'


def _path_variants(path: Path) -> list[str]:
    """Include both logical and resolved macOS paths (e.g. /var vs /private/var) when they differ."""
    raw = str(path)
    try:
        resolved = str(path.resolve())
    except OSError:
        resolved = raw
    return [raw] if raw == resolved else [raw, resolved]


def build_seatbelt_profile(policy: SandboxPolicy, *, proxy_port: int | None = None,
                           mcp_socket: Path | None = None) -> str:
    """Compile *policy* into a macOS Seatbelt (.sb) profile. In SBPL, the last matching rule wins."""
    lines: list[str] = [
        "(version 1)",
        "(allow default)",
        "",
        ";; Deny all filesystem writes by default; allow only explicitly scoped targets.",
        "(deny file-write*)",
        "(allow file-write*",
        '  (literal "/dev/null")',
        '  (literal "/dev/zero")',
        '  (literal "/dev/tty")',
        '  (literal "/dev/dtracehelper")',
        '  (regex #"^/dev/fd/"))',
    ]

    # Writable paths (tmpdir, workdir in workspace mode, and user-configured extras).
    write_rules: list[str] = []
    for path in policy.writable_paths:
        for variant in _path_variants(path):
            write_rules.append(f"  (subpath {_sbpl_quote(variant)})")
    if write_rules:
        lines.append("(allow file-write*")
        lines.extend(write_rules)
        lines[-1] += ")"

    # Re-deny protected subpaths inside writable paths (.git/hooks, .git/config, ...).
    ro_rules: list[str] = []
    for path in policy.readonly_paths:
        if policy.session_dir is not None and (path == policy.session_dir or policy.session_dir in path.parents):
            continue
        for variant in _path_variants(path):
            ro_rules.append(f"  (subpath {_sbpl_quote(variant)})")
    if ro_rules:
        lines.append("(deny file-write*")
        lines.extend(ro_rules)
        lines[-1] += ")"

    # Deny reading sensitive host files and directories (~/.freehand, ~/.ssh, ~/.aws, Keychains, ...).
    deny_read_rules: list[str] = []
    for path in policy.denied_read_paths:
        for variant in _path_variants(path):
            deny_read_rules.append(f"  (subpath {_sbpl_quote(variant)})")
    if deny_read_rules:
        lines.append("(deny file-read*")
        lines.extend(deny_read_rules)
        lines[-1] += ")"

    # Re-expose active session's transcript.json (RW + atomic temp rename) and log/outputs (RO).
    if policy.session_dir is not None:
        sdir = str(policy.session_dir)
        meta_literals = [
            f"  (literal {_sbpl_quote(str(p))})"
            for p in (policy.freehand_home, policy.freehand_home / "sessions", policy.session_dir)
        ]
        lines.append("(allow file-read-metadata")
        lines.extend(meta_literals)
        lines[-1] += ")"

        read_allow: list[str] = []
        if policy.transcript_path is not None:
            for v in _path_variants(policy.transcript_path):
                read_allow.append(f"  (literal {_sbpl_quote(v)})")
        if policy.outputs_dir is not None:
            for v in _path_variants(policy.outputs_dir):
                read_allow.append(f"  (subpath {_sbpl_quote(v)})")
        if read_allow:
            lines.append("(allow file-read*")
            lines.extend(read_allow)
            lines[-1] += ")"

        # Allow editing transcript.json in-place or via atomic rename inside session_dir.
        esc_sdir = re.escape(sdir)
        tmp_re = f"^{esc_sdir}/transcript\\.json\\..*"
        lines.append("(allow file-write*")
        if policy.transcript_path is not None:
            lines.append(f"  (literal {_sbpl_quote(str(policy.transcript_path))})")
        lines.append(f"  (regex {_sbpl_regex(tmp_re)}))")

        # Explicitly guard session siblings so no atomic rename or write can touch them.
        sibling_rules = [
            f"  (subpath {_sbpl_quote(str(policy.session_dir / name))})" for name in SESSION_READONLY_NAMES
        ]
        lines.append("(deny file-write*")
        lines.extend(sibling_rules)
        lines[-1] += ")"

    # Allow connecting to the MCP bridge socket if configured.
    if mcp_socket is not None:
        lines.append(f"(allow file-read* file-write* (literal {_sbpl_quote(str(mcp_socket))}))")

    # Network policy: deny all direct network access; allow local Unix sockets and the host proxy port only.
    lines.append("")
    lines.append(";; Network isolation: deny direct egress; allow local Unix sockets and optional host proxy port.")
    lines.append("(deny network*)")
    lines.append("(allow network-outbound (local unix))")
    if proxy_port is not None:
        lines.append(f'(allow network-outbound (remote tcp "localhost:{int(proxy_port)}"))')
    return "\n".join(lines) + "\n"


class SeatbeltBackend(SandboxBackend):
    """macOS Seatbelt isolation via /usr/bin/sandbox-exec."""

    name = "seatbelt"

    def available(self) -> tuple[bool, str]:
        if sys.platform != "darwin":
            return False, "requires macOS"
        if os.path.isfile(SANDBOX_EXEC) and os.access(SANDBOX_EXEC, os.X_OK):
            return True, SANDBOX_EXEC
        return False, f"{SANDBOX_EXEC} not found"

    def spawn(self, command: str, cwd: Path, env: dict[str, str], stdout_file: Any,
              policy: SandboxPolicy, *, proxy_endpoint: str | None = None,
              proxy_token: str | None = None, mcp_socket: Path | None = None) -> RunningCommand:
        ok, detail = self.available()
        if not ok:
            raise SandboxError(f"macOS Seatbelt sandbox unavailable: {detail}")
        proxy_port: int | None = None
        child_env = {**env, "TMPDIR": str(policy.tmpdir)}
        if proxy_endpoint and not proxy_endpoint.startswith("unix://"):
            parsed = urlsplit(proxy_endpoint)
            if parsed.port:
                proxy_port = int(parsed.port)
                for key in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
                    child_env[key] = proxy_endpoint
                if proxy_token:
                    socks_url = f"socks5h://fh:{proxy_token}@127.0.0.1:{proxy_port}"
                    child_env["ALL_PROXY"] = child_env["all_proxy"] = socks_url

        profile = build_seatbelt_profile(policy, proxy_port=proxy_port, mcp_socket=mcp_socket)
        fd, profile_path = tempfile.mkstemp(prefix="fh-seatbelt-", suffix=".sb", dir=str(policy.tmpdir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as pf:
                pf.write(profile)
            os.chmod(profile_path, 0o600)
        except BaseException:
            try:
                os.unlink(profile_path)
            except OSError:
                pass
            raise

        def _cleanup() -> None:
            try:
                os.unlink(profile_path)
            except OSError:
                pass

        shell = shutil.which("bash") or shutil.which("sh") or "/bin/bash"
        argv = [SANDBOX_EXEC, "-f", profile_path, shell, "-lc", command]
        try:
            proc = subprocess.Popen(
                argv, cwd=str(cwd), stdout=stdout_file, stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL, start_new_session=True, env=child_env,
            )
        except BaseException:
            _cleanup()
            raise
        return PosixProcess(proc, on_close=_cleanup)
