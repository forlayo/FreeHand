"""Declarative, OS-agnostic sandbox configuration and resolved policy.

Policies describe *what* a sandboxed command may touch (paths, network rules, environment filtering), never OS flags.
Each platform backend (Linux bwrap/Landlock, macOS Seatbelt, future Windows/microVM) compiles a SandboxPolicy into its
own enforcement primitives.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MODES = ("off", "read-only", "workspace")
NETWORK_MODES = ("off", "allowlist", "full")
BACKENDS = ("auto", "bwrap", "landlock", "seatbelt")
_ALLOWED_KEYS = frozenset({
    "mode", "backend", "network", "allowed_domains", "writable_paths",
    "denied_read_paths", "protect_git", "allow_env_secrets",
})

# Session siblings inside $FREEHAND_SESSION that must remain read-only even when transcript.json is editable.
SESSION_READONLY_NAMES = ("config.json", "session.json", "prompt.md", ".state", "log")


@dataclass(frozen=True)
class SandboxConfig:
    mode: str = "off"
    backend: str = "auto"
    network: str = "off"
    allowed_domains: tuple[str, ...] = ()
    writable_paths: tuple[str, ...] = ()
    denied_read_paths: tuple[str, ...] = ()
    protect_git: bool = True
    allow_env_secrets: bool = False

    def enabled(self) -> bool:
        return self.mode != "off"

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "backend": self.backend,
            "network": self.network,
            "allowed_domains": list(self.allowed_domains),
            "writable_paths": list(self.writable_paths),
            "denied_read_paths": list(self.denied_read_paths),
            "protect_git": self.protect_git,
            "allow_env_secrets": self.allow_env_secrets,
        }


@dataclass(frozen=True)
class SandboxPolicy:
    mode: str
    backend: str
    workdir: Path
    tmpdir: Path
    freehand_home: Path
    session_dir: Path | None
    transcript_path: Path | None
    outputs_dir: Path | None
    writable_paths: tuple[Path, ...]
    readonly_paths: tuple[Path, ...]
    denied_read_paths: tuple[Path, ...]
    network: str
    allowed_domains: tuple[str, ...]
    allow_env_secrets: bool


def _check_str_list(value: Any, field: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(x, str) and x.strip() for x in value):
        raise ValueError(f"sandbox.{field} must be a list of non-empty strings")
    return tuple(x.strip() for x in value)


def validate(raw: Any) -> None:
    """Raise ValueError when *raw* is not a valid sandbox configuration (fail closed on typos)."""
    parse_config(raw)


def parse_config(raw: Any) -> SandboxConfig:
    """Normalize user config (None, bool, mode string, or dict) into a validated SandboxConfig."""
    if raw is None or raw is False:
        return SandboxConfig(mode="off")
    if raw is True:
        return SandboxConfig(mode="workspace")
    if isinstance(raw, str):
        mode = raw.strip().lower()
        if mode not in MODES:
            raise ValueError(f"sandbox must be one of {', '.join(MODES)}, got {raw!r}")
        return SandboxConfig(mode=mode)
    if not isinstance(raw, dict):
        raise ValueError("sandbox must be a mode string, boolean, or JSON object")
    unknown = sorted(k for k in raw if k not in _ALLOWED_KEYS)
    if unknown:
        raise ValueError(f"sandbox has unknown key(s): {', '.join(unknown)}")
    mode = str(raw.get("mode", "workspace")).strip().lower()
    if mode not in MODES:
        raise ValueError(f"sandbox.mode must be one of {', '.join(MODES)}, got {mode!r}")
    backend = str(raw.get("backend", "auto")).strip().lower()
    if backend not in BACKENDS:
        raise ValueError(f"sandbox.backend must be one of {', '.join(BACKENDS)}, got {backend!r}")
    network = str(raw.get("network", "off")).strip().lower()
    if network not in NETWORK_MODES:
        raise ValueError(f"sandbox.network must be one of {', '.join(NETWORK_MODES)}, got {network!r}")
    allowed_domains = _check_str_list(raw.get("allowed_domains"), "allowed_domains")
    writable_paths = _check_str_list(raw.get("writable_paths"), "writable_paths")
    denied_read_paths = _check_str_list(raw.get("denied_read_paths"), "denied_read_paths")
    protect_git = raw.get("protect_git", True)
    if type(protect_git) is not bool:
        raise ValueError("sandbox.protect_git must be true or false")
    allow_env_secrets = raw.get("allow_env_secrets", False)
    if type(allow_env_secrets) is not bool:
        raise ValueError("sandbox.allow_env_secrets must be true or false")
    return SandboxConfig(
        mode=mode,
        backend=backend,
        network=network,
        allowed_domains=allowed_domains,
        writable_paths=writable_paths,
        denied_read_paths=denied_read_paths,
        protect_git=protect_git,
        allow_env_secrets=allow_env_secrets,
    )


def merge_overrides(base: SandboxConfig, *, mode: str | None = None, network: str | None = None,
                    backend: str | None = None) -> SandboxConfig:
    """Apply explicit CLI/session overrides on top of *base*, validating the result."""
    data = base.to_dict()
    if mode is not None:
        data["mode"] = mode
    if network is not None:
        data["network"] = network
    if backend is not None:
        data["backend"] = backend
    return parse_config(data)


def _resolve(path: Path | str) -> Path:
    return Path(os.path.expanduser(str(path))).resolve()


def _dedupe(paths: list[Path]) -> tuple[Path, ...]:
    seen: set[Path] = set()
    out: list[Path] = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return tuple(out)


def default_denied_read_paths(freehand_home: Path, home_dir: Path | None = None,
                              platform_name: str = sys.platform) -> list[Path]:
    """Host credential and configuration paths hidden from sandboxed commands by default."""
    home = _resolve(home_dir if home_dir is not None else Path.home())
    fh = _resolve(freehand_home)
    paths: list[Path] = [
        fh,
        home / ".ssh",
        home / ".aws",
        home / ".gnupg",
        home / ".kube",
        home / ".docker" / "config.json",
        home / ".netrc",
        home / ".git-credentials",
        home / ".npmrc",
        home / ".pypirc",
        home / ".config" / "gh",
        home / ".config" / "gcloud",
        home / ".config" / "helm",
        home / ".azure",
        home / ".terraform.d",
    ]
    if platform_name == "darwin":
        paths.append(home / "Library" / "Keychains")
    elif platform_name == "win32":
        appdata = os.environ.get("APPDATA")
        local_appdata = os.environ.get("LOCALAPPDATA")
        if appdata:
            paths.append(_resolve(Path(appdata) / "Microsoft" / "Credentials"))
        if local_appdata:
            paths.append(_resolve(Path(local_appdata) / "Microsoft" / "Credentials"))
    return paths


def _git_protected_paths(workdir: Path) -> list[Path]:
    """VCS hooks and config inside *workdir* that a prompt-injected command must not tamper with."""
    out: list[Path] = []
    # Walk from workdir up to its enclosing git root (if any), keeping only paths inside workdir.
    candidates = [workdir, *workdir.parents]
    for base in candidates:
        dotgit = base / ".git"
        if dotgit.is_dir():
            for rel in ("hooks", "config"):
                target = (dotgit / rel).resolve()
                if target == workdir or workdir in target.parents:
                    out.append(target)
            break
        if dotgit.is_file():
            # Git worktree pointer file: protect the file itself so the agent cannot retarget gitdir.
            resolved = dotgit.resolve()
            if resolved == workdir or workdir in resolved.parents:
                out.append(resolved)
            try:
                first = dotgit.read_text(encoding="utf-8", errors="replace").splitlines()[0]
            except (OSError, IndexError):
                first = ""
            if first.startswith("gitdir:"):
                raw_dir = first.split(":", 1)[1].strip()
                gdir = Path(raw_dir)
                if not gdir.is_absolute():
                    gdir = (base / gdir).resolve()
                else:
                    gdir = gdir.resolve()
                for rel in ("hooks", "config"):
                    target = gdir / rel
                    if target == workdir or workdir in target.parents:
                        out.append(target)
            break
    gitmodules = workdir / ".gitmodules"
    if gitmodules.exists():
        out.append(gitmodules.resolve())
    return out


def build_policy(config: SandboxConfig, *, workdir: Path, session_dir: Path | None,
                 freehand_home: Path, tmpdir: Path, home_dir: Path | None = None,
                 platform_name: str = sys.platform) -> SandboxPolicy:
    """Resolve *config* into concrete canonical paths for a session."""
    resolved_work = _resolve(workdir)
    resolved_tmp = _resolve(tmpdir)
    resolved_fh = _resolve(freehand_home)
    resolved_session = _resolve(session_dir) if session_dir is not None else None
    transcript = resolved_session / "transcript.json" if resolved_session is not None else None
    outputs = resolved_session / "log" / "outputs" if resolved_session is not None else None

    writable: list[Path] = [resolved_tmp]
    if config.mode == "workspace":
        writable.append(resolved_work)
    for extra in config.writable_paths:
        writable.append(_resolve(extra))

    readonly: list[Path] = []
    if config.mode == "workspace" and config.protect_git:
        readonly.extend(_git_protected_paths(resolved_work))
    if resolved_session is not None:
        for name in SESSION_READONLY_NAMES:
            readonly.append(resolved_session / name)

    denied = default_denied_read_paths(resolved_fh, home_dir=home_dir, platform_name=platform_name)
    for extra in config.denied_read_paths:
        denied.append(_resolve(extra))

    return SandboxPolicy(
        mode=config.mode,
        backend=config.backend,
        workdir=resolved_work,
        tmpdir=resolved_tmp,
        freehand_home=resolved_fh,
        session_dir=resolved_session,
        transcript_path=transcript,
        outputs_dir=outputs,
        writable_paths=_dedupe(writable),
        readonly_paths=_dedupe(readonly),
        denied_read_paths=_dedupe(denied),
        network=config.network,
        allowed_domains=config.allowed_domains,
        allow_env_secrets=config.allow_env_secrets,
    )
