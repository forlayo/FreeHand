"""Linux sandbox backends: Bubblewrap (namespaces) + Landlock LSM (pure ctypes fallback and defense-in-depth)."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from freehand.sandbox._linux_exec import landlock_abi_version
from freehand.sandbox.backend import PosixProcess, RunningCommand, SandboxBackend, SandboxError
from freehand.sandbox.policy import SESSION_READONLY_NAMES, SandboxPolicy


def _helper_cmd(spec_json: str) -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable, "__sandbox_exec__", spec_json]
    helper = Path(__file__).resolve().with_name("_linux_exec.py")
    return [sys.executable, str(helper), spec_json]


def _is_under(path: Path, parent: Path) -> bool:
    return path == parent or parent in path.parents


def _shell_path() -> str:
    return shutil.which("bash") or shutil.which("sh") or "/bin/bash"


def _landlock_ro_paths(policy: SandboxPolicy) -> list[str]:
    """System and toolchain paths allowed read-only under Landlock while keeping denied_read_paths excluded."""
    denied = set(policy.denied_read_paths)
    home = Path.home().resolve()
    candidates: list[Path] = [
        Path("/usr"), Path("/lib"), Path("/lib64"), Path("/lib32"),
        Path("/bin"), Path("/sbin"), Path("/etc"), Path("/proc"),
        Path("/dev"), Path("/sys"), Path("/opt"), Path("/run"),
        Path(sys.prefix).resolve(),
        Path(sys.base_prefix).resolve(),
    ]
    # Add non-secret top-level entries under $HOME so user toolchains (~/.local, ~/.cargo, ~/.nvm, ...) keep working.
    if home.is_dir():
        try:
            for entry in sorted(home.iterdir()):
                resolved = entry.resolve()
                if any(_is_under(resolved, d) or _is_under(d, resolved) for d in denied):
                    continue
                candidates.append(entry)
        except OSError:
            pass
    if policy.mode == "read-only":
        candidates.append(policy.workdir)
    if policy.outputs_dir is not None and policy.outputs_dir.exists():
        candidates.append(policy.outputs_dir)
    if policy.session_dir is not None:
        for name in SESSION_READONLY_NAMES:
            p = policy.session_dir / name
            if p.exists():
                candidates.append(p)
    seen: set[str] = set()
    out: list[str] = []
    for p in candidates:
        if not p.exists():
            continue
        s = str(p)
        if s not in seen and not any(_is_under(p.resolve(), d) for d in denied):
            seen.add(s)
            out.append(s)
    return out


def _landlock_rw_paths(policy: SandboxPolicy, bridge_dirs: list[Path]) -> list[str]:
    rw: list[Path] = list(policy.writable_paths)
    if policy.transcript_path is not None:
        # Allow atomic rename/write of transcript.json when session_dir exists.
        rw.append(policy.transcript_path if policy.transcript_path.exists() else policy.session_dir or policy.tmpdir)
    rw.extend(bridge_dirs)
    seen: set[str] = set()
    out: list[str] = []
    for p in rw:
        if p.exists():
            s = str(p)
            if s not in seen:
                seen.add(s)
                out.append(s)
    return out


def build_bwrap_argv(policy: SandboxPolicy, *, inner_argv: list[str], cwd: Path,
                     bwrap_bin: str = "bwrap", bridge_dirs: list[Path] | None = None) -> list[str]:
    """Compile *policy* into a bubblewrap command line (mount/PID/IPC/UTS/net namespaces)."""
    argv: list[str] = [
        bwrap_bin,
        "--die-with-parent",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try",
        "--unshare-net",
        "--ro-bind", "/", "/",
        "--dev", "/dev",
        "--proc", "/proc",
        "--tmpfs", "/tmp",
    ]
    tmp_root = Path("/tmp")

    # Mask sensitive host paths before exposing writable workspace or the active session's transcript.
    # Resolve symlinks (e.g. Stow/WSL dotfiles) so bwrap mounts onto the real target rather than failing on a symlink.
    masked_dirs: list[Path] = []
    masked_files: set[Path] = set()
    for denied in policy.denied_read_paths:
        if not denied.exists():
            continue
        try:
            target = denied.resolve()
        except OSError:
            continue
        if _is_under(target, tmp_root):
            continue  # Already masked by --tmpfs /tmp.
        if any(_is_under(target, m) for m in masked_dirs):
            continue
        if target.is_dir():
            argv.extend(["--tmpfs", str(target)])
            masked_dirs.append(target)
        elif target not in masked_files:
            argv.extend(["--ro-bind", "/dev/null", str(target)])
            masked_files.add(target)

    # If the Python interpreter's prefix lives under /tmp (e.g. a test venv), keep it readable inside --tmpfs /tmp.
    for prefix in dict.fromkeys((Path(sys.prefix).resolve(), Path(sys.base_prefix).resolve())):
        if _is_under(prefix, tmp_root) and prefix.exists():
            argv.extend(["--ro-bind", str(prefix), str(prefix)])

    # If workdir lives under /tmp in read-only mode, expose it read-only so `--tmpfs /tmp` does not hide it.
    if policy.workdir not in policy.writable_paths and _is_under(policy.workdir, tmp_root) and policy.workdir.exists():
        argv.extend(["--ro-bind", str(policy.workdir), str(policy.workdir)])

    # Bind private session tmpdir and writable workspace paths.
    for path in policy.writable_paths:
        if path.exists():
            argv.extend(["--bind", str(path), str(path)])

    # Re-protect sensitive VCS/config paths inside writable paths (e.g. .git/hooks, .git/config).
    for ro_path in policy.readonly_paths:
        if policy.session_dir is not None and _is_under(ro_path, policy.session_dir):
            continue  # Handled explicitly when exposing the active session directory below.
        if ro_path.exists() and any(_is_under(ro_path, w) for w in policy.writable_paths):
            argv.extend(["--ro-bind", str(ro_path), str(ro_path)])

    # Re-expose only the active session directory so transcript.json is editable while siblings stay read-only.
    if policy.session_dir is not None and policy.session_dir.exists():
        argv.extend(["--bind", str(policy.session_dir), str(policy.session_dir)])
        for name in SESSION_READONLY_NAMES:
            sibling = policy.session_dir / name
            if sibling.exists():
                argv.extend(["--ro-bind", str(sibling), str(sibling)])

    for bdir in bridge_dirs or []:
        if bdir.exists():
            argv.extend(["--bind", str(bdir), str(bdir)])

    argv.extend(["--chdir", str(cwd), "--", *inner_argv])
    return argv


class BubblewrapBackend(SandboxBackend):
    """Linux namespace isolation via bubblewrap, optionally stacked with Landlock."""

    name = "bwrap"

    def __init__(self, bwrap_bin: str | None = None, *, stack_landlock: bool = True) -> None:
        self._bwrap_bin = bwrap_bin
        self._stack_landlock = stack_landlock
        self._probe_cache: tuple[bool, str] | None = None

    def _bin(self) -> str | None:
        return self._bwrap_bin or shutil.which("bwrap")

    def available(self) -> tuple[bool, str]:
        if self._probe_cache is not None:
            return self._probe_cache
        if sys.platform != "linux":
            self._probe_cache = (False, "requires Linux")
            return self._probe_cache
        binary = self._bin()
        if not binary:
            self._probe_cache = (False, "bwrap not found on PATH")
            return self._probe_cache
        try:
            res = subprocess.run(
                [binary, "--ro-bind", "/", "/", "--unshare-net", "--unshare-pid", "--", "/bin/true"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            self._probe_cache = (False, f"bwrap probe failed: {exc}")
            return self._probe_cache
        if res.returncode != 0:
            err = res.stderr.decode("utf-8", "replace").strip().splitlines()
            msg = err[-1] if err else f"exit {res.returncode}"
            self._probe_cache = (False, f"bwrap unavailable ({msg})")
            return self._probe_cache
        self._probe_cache = (True, binary)
        return self._probe_cache

    def spawn(self, command: str, cwd: Path, env: dict[str, str], stdout_file: Any,
              policy: SandboxPolicy, *, proxy_endpoint: str | None = None,
              proxy_token: str | None = None, mcp_socket: Path | None = None) -> RunningCommand:
        binary = self._bin()
        if not binary:
            raise SandboxError("bubblewrap (bwrap) is not installed")
        bridge_dirs: list[Path] = []
        proxy_unix: str | None = None
        if proxy_endpoint and proxy_endpoint.startswith("unix://"):
            proxy_unix = proxy_endpoint[len("unix://"):]
            bridge_dirs.append(Path(proxy_unix).parent)
        if mcp_socket is not None:
            bdir = mcp_socket.parent
            if bdir not in bridge_dirs:
                bridge_dirs.append(bdir)

        shell = _shell_path()
        use_helper = bool(proxy_unix)
        if use_helper:
            spec = {
                "shell": shell,
                "command": command,
                "cwd": str(cwd),
                "proxy_unix": proxy_unix,
                "proxy_token": proxy_token or "",
                "landlock": None,
            }
            inner = _helper_cmd(json.dumps(spec))
        else:
            inner = [shell, "-lc", command]

        argv = build_bwrap_argv(policy, inner_argv=inner, cwd=cwd, bwrap_bin=binary, bridge_dirs=bridge_dirs)
        child_env = {**env, "TMPDIR": str(policy.tmpdir)}
        proc = subprocess.Popen(
            argv, cwd=str(cwd), stdout=stdout_file, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL, start_new_session=True, env=child_env,
        )
        return PosixProcess(proc)


class LandlockBackend(SandboxBackend):
    """Pure-kernel Linux Landlock LSM backend (zero external binaries; works when user namespaces are restricted)."""

    name = "landlock"

    def available(self) -> tuple[bool, str]:
        if sys.platform != "linux":
            return False, "requires Linux"
        abi = landlock_abi_version()
        if abi is None:
            return False, "kernel Landlock LSM not enabled"
        net = " (with TCP port restriction)" if abi >= 4 else " (filesystem only; TCP requires ABI v4+)"
        return True, f"Landlock ABI v{abi}{net}"

    def spawn(self, command: str, cwd: Path, env: dict[str, str], stdout_file: Any,
              policy: SandboxPolicy, *, proxy_endpoint: str | None = None,
              proxy_token: str | None = None, mcp_socket: Path | None = None) -> RunningCommand:
        abi = landlock_abi_version()
        if abi is None:
            raise SandboxError("Linux Landlock LSM is not available on this kernel")
        bridge_dirs: list[Path] = []
        allowed_ports: list[int] = []
        proxy_unix: str | None = None
        child_env = {**env, "TMPDIR": str(policy.tmpdir)}

        if proxy_endpoint:
            if proxy_endpoint.startswith("unix://"):
                proxy_unix = proxy_endpoint[len("unix://"):]
                bridge_dirs.append(Path(proxy_unix).parent)
            else:
                parsed = urlsplit(proxy_endpoint)
                if parsed.port:
                    allowed_ports.append(int(parsed.port))
                    for key in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
                        child_env[key] = proxy_endpoint
                    if proxy_token:
                        socks_url = f"socks5h://fh:{proxy_token}@127.0.0.1:{parsed.port}"
                        child_env["ALL_PROXY"] = child_env["all_proxy"] = socks_url
        if mcp_socket is not None and mcp_socket.parent not in bridge_dirs:
            bridge_dirs.append(mcp_socket.parent)

        spec = {
            "shell": _shell_path(),
            "command": command,
            "cwd": str(cwd),
            "proxy_unix": proxy_unix,
            "proxy_token": proxy_token or "",
            "landlock": {
                "ro_paths": _landlock_ro_paths(policy),
                "rw_paths": _landlock_rw_paths(policy, bridge_dirs),
                "restrict_net": True,
                "allowed_tcp_ports": allowed_ports,
            },
        }
        argv = _helper_cmd(json.dumps(spec))
        proc = subprocess.Popen(
            argv, cwd=str(cwd), stdout=stdout_file, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL, start_new_session=True, env=child_env,
        )
        return PosixProcess(proc)
