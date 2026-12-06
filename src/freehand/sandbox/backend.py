"""OS-agnostic sandbox backend and running-command protocols.

Keeping process lifecycle behind RunningCommand and SandboxBackend allows POSIX backends (bwrap, Landlock, Seatbelt),
future Windows backends (MXC / Restricted Token + Job Objects), and session-scoped microVMs to share one contract.
"""
from __future__ import annotations

import os
import signal
import subprocess
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Callable

from freehand.sandbox.policy import SandboxPolicy


class SandboxError(RuntimeError):
    """Raised when a configured sandbox cannot be initialized or enforced (fail closed)."""


class RunningCommand(ABC):
    """Handle for one in-flight sandboxed command."""

    @abstractmethod
    def wait(self, timeout: float | None = None) -> int:
        """Wait for completion and return the exit status, raising subprocess.TimeoutExpired on timeout."""

    @abstractmethod
    def kill_group(self) -> None:
        """Force-terminate the command and every descendant process it spawned."""

    def close(self) -> None:
        """Release any per-command temporary resources (profiles, pipes, temp files)."""


class PosixProcess(RunningCommand):
    """RunningCommand backed by a subprocess.Popen started in its own session/process group."""

    def __init__(self, proc: subprocess.Popen[Any], on_close: Callable[[], None] | None = None) -> None:
        self.proc = proc
        self.pid = proc.pid
        self._on_close = on_close
        self._closed = False

    def wait(self, timeout: float | None = None) -> int:
        return int(self.proc.wait(timeout=timeout))

    def kill_group(self) -> None:
        if hasattr(os, "killpg"):
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
                return
            except (ProcessLookupError, PermissionError):
                pass
        try:
            self.proc.kill()
        except OSError:
            pass

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._on_close is not None:
            try:
                self._on_close()
            except Exception:  # noqa: BLE001
                pass


class SandboxBackend(ABC):
    """Platform-specific enforcement backend compiling a SandboxPolicy into isolated execution."""

    name: str = "base"

    @abstractmethod
    def available(self) -> tuple[bool, str]:
        """Return (is_available, detail) for diagnostics and auto-selection."""

    def start(self, policy: SandboxPolicy) -> None:
        """Optional session-level setup (e.g. starting a persistent VM or helper)."""

    @abstractmethod
    def spawn(self, command: str, cwd: Path, env: dict[str, str], stdout_file: Any,
              policy: SandboxPolicy, *, proxy_endpoint: str | None = None,
              proxy_token: str | None = None, mcp_socket: Path | None = None) -> RunningCommand:
        """Start *command* inside the sandbox and return its RunningCommand handle."""

    def close(self) -> None:
        """Optional session-level teardown."""
