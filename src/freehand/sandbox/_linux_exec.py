"""Single-threaded Linux child launcher: applies Landlock LSM and/or local proxy bridge before running bash.

Invoked via `python -m freehand.sandbox._linux_exec` (or frozen `freehand __sandbox_exec__`) so kernel restrictions
are never installed inside a multi-threaded parent's fork()/preexec_fn window.
"""
from __future__ import annotations

import ctypes
import json
import os
import platform
import signal
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

# Unified syscall numbers across Linux x86_64, aarch64, and riscv64 (Linux 5.13+).
_SYS_LANDLOCK_CREATE_RULESET = 444
_SYS_LANDLOCK_ADD_RULE = 445
_SYS_LANDLOCK_RESTRICT_SELF = 446
_LANDLOCK_ARCHS = frozenset({"x86_64", "amd64", "aarch64", "arm64", "riscv64"})

_PR_SET_NO_NEW_PRIVS = 38
_LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
_LANDLOCK_RULE_PATH_BENEATH = 1
_LANDLOCK_RULE_NET_PORT = 2

_FS_EXECUTE = 1 << 0
_FS_WRITE_FILE = 1 << 1
_FS_READ_FILE = 1 << 2
_FS_READ_DIR = 1 << 3
_FS_REMOVE_DIR = 1 << 4
_FS_REMOVE_FILE = 1 << 5
_FS_MAKE_CHAR = 1 << 6
_FS_MAKE_DIR = 1 << 7
_FS_MAKE_REG = 1 << 8
_FS_MAKE_SOCK = 1 << 9
_FS_MAKE_FIFO = 1 << 10
_FS_MAKE_BLOCK = 1 << 11
_FS_MAKE_SYM = 1 << 12
_FS_REFER = 1 << 13        # ABI >= 2
_FS_TRUNCATE = 1 << 14     # ABI >= 3
_FS_IOCTL_DEV = 1 << 15    # ABI >= 5

_NET_BIND_TCP = 1 << 0     # ABI >= 4
_NET_CONNECT_TCP = 1 << 1  # ABI >= 4

_O_PATH = getattr(os, "O_PATH", 0o10000000)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0o2000000)


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64)]


class _PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


class _NetPortAttr(ctypes.Structure):
    _fields_ = [("allowed_access", ctypes.c_uint64), ("port", ctypes.c_uint64)]


def _libc() -> ctypes.CDLL:
    lib = ctypes.CDLL(None, use_errno=True)
    lib.syscall.restype = ctypes.c_long
    lib.prctl.restype = ctypes.c_int
    return lib


def landlock_abi_version() -> int | None:
    """Return the host kernel's Landlock ABI version (>= 1), or None if unsupported/disabled."""
    if sys.platform != "linux" or platform.machine().lower() not in _LANDLOCK_ARCHS:
        return None
    try:
        lib = _libc()
        ver = int(lib.syscall(
            ctypes.c_long(_SYS_LANDLOCK_CREATE_RULESET),
            ctypes.c_void_p(0),
            ctypes.c_size_t(0),
            ctypes.c_uint32(_LANDLOCK_CREATE_RULESET_VERSION),
        ))
        return ver if ver >= 1 else None
    except OSError:
        return None


def _fs_masks(abi: int) -> tuple[int, int, int, int]:
    """Return (handled_fs, dir_ro, dir_rw, file_only_mask) compatible with Landlock *abi*."""
    ro = _FS_EXECUTE | _FS_READ_FILE | _FS_READ_DIR
    rw = (ro | _FS_WRITE_FILE | _FS_REMOVE_DIR | _FS_REMOVE_FILE | _FS_MAKE_CHAR | _FS_MAKE_DIR
          | _FS_MAKE_REG | _FS_MAKE_SOCK | _FS_MAKE_FIFO | _FS_MAKE_BLOCK | _FS_MAKE_SYM)
    file_only = _FS_EXECUTE | _FS_READ_FILE | _FS_WRITE_FILE
    if abi >= 2:
        rw |= _FS_REFER
    if abi >= 3:
        rw |= _FS_TRUNCATE
        file_only |= _FS_TRUNCATE
    if abi >= 5:
        ro |= _FS_IOCTL_DEV
        rw |= _FS_IOCTL_DEV
        file_only |= _FS_IOCTL_DEV
    return rw, ro, rw, file_only


def apply_landlock(ro_paths: list[str], rw_paths: list[str], *, restrict_net: bool = False,
                   allowed_tcp_ports: list[int] | None = None) -> int:
    """Install Landlock filesystem (and ABI >= 4 TCP) rules on the current process. Returns ABI version."""
    abi = landlock_abi_version()
    if abi is None:
        raise OSError("Linux Landlock LSM is not available on this kernel")
    lib = _libc()
    handled_fs, dir_ro, dir_rw, file_only = _fs_masks(abi)
    use_net = restrict_net and abi >= 4
    handled_net = (_NET_BIND_TCP | _NET_CONNECT_TCP) if use_net else 0
    attr = _RulesetAttr(handled_access_fs=handled_fs, handled_access_net=handled_net)
    attr_size = 16 if use_net else 8
    ruleset_fd = int(lib.syscall(
        ctypes.c_long(_SYS_LANDLOCK_CREATE_RULESET),
        ctypes.byref(attr),
        ctypes.c_size_t(attr_size),
        ctypes.c_uint32(0),
    ))
    if ruleset_fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), "landlock_create_ruleset")

    try:
        def add_path(raw: str, access_dir: int) -> None:
            try:
                fd = os.open(raw, _O_PATH | _O_CLOEXEC)
            except OSError:
                return
            try:
                st = os.fstat(fd)
                access = access_dir if stat.S_ISDIR(st.st_mode) else (access_dir & file_only)
                if not access:
                    return
                rule = _PathBeneathAttr(allowed_access=access, parent_fd=fd)
                rc = int(lib.syscall(
                    ctypes.c_long(_SYS_LANDLOCK_ADD_RULE),
                    ctypes.c_int(ruleset_fd),
                    ctypes.c_int(_LANDLOCK_RULE_PATH_BENEATH),
                    ctypes.byref(rule),
                    ctypes.c_uint32(0),
                ))
                if rc < 0:
                    err = ctypes.get_errno()
                    raise OSError(err, os.strerror(err), f"landlock_add_rule({raw})")
            finally:
                os.close(fd)

        for p in ro_paths:
            add_path(p, dir_ro)
        for p in rw_paths:
            add_path(p, dir_rw)

        if use_net:
            for port in allowed_tcp_ports or []:
                net_rule = _NetPortAttr(allowed_access=_NET_CONNECT_TCP, port=int(port))
                rc = int(lib.syscall(
                    ctypes.c_long(_SYS_LANDLOCK_ADD_RULE),
                    ctypes.c_int(ruleset_fd),
                    ctypes.c_int(_LANDLOCK_RULE_NET_PORT),
                    ctypes.byref(net_rule),
                    ctypes.c_uint32(0),
                ))
                if rc < 0:
                    err = ctypes.get_errno()
                    raise OSError(err, os.strerror(err), f"landlock_add_rule(port={port})")

        if lib.prctl(ctypes.c_int(_PR_SET_NO_NEW_PRIVS), ctypes.c_ulong(1), ctypes.c_ulong(0),
                     ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), "prctl(PR_SET_NO_NEW_PRIVS)")

        if int(lib.syscall(ctypes.c_long(_SYS_LANDLOCK_RESTRICT_SELF), ctypes.c_int(ruleset_fd),
                           ctypes.c_uint32(0))) < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), "landlock_restrict_self")
    finally:
        os.close(ruleset_fd)
    return abi


def _set_proxy_env(env: dict[str, str], port: int, token: str) -> None:
    http_url = f"http://fh:{token}@127.0.0.1:{port}"
    socks_url = f"socks5h://fh:{token}@127.0.0.1:{port}"
    for key in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
        env[key] = http_url
    for key in ("ALL_PROXY", "all_proxy"):
        env[key] = socks_url


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args[:1] == ["__sandbox_exec__"]:
        args = args[1:]
    if not args:
        print("freehand sandbox helper: missing spec payload", file=sys.stderr)
        return 2
    spec_arg = args[0]
    if spec_arg.startswith("@"):
        spec: dict[str, Any] = json.loads(Path(spec_arg[1:]).read_text(encoding="utf-8"))
    else:
        spec = json.loads(spec_arg)

    shell = str(spec["shell"])
    command = str(spec["command"])
    cwd = str(spec["cwd"])
    env = dict(os.environ)

    proxy_unix = spec.get("proxy_unix")
    proxy_token = str(spec.get("proxy_token") or "")
    landlock_cfg = spec.get("landlock")

    if proxy_unix:
        pkg_root = str(Path(__file__).resolve().parents[2])
        if pkg_root not in sys.path:
            sys.path.insert(0, pkg_root)
        from freehand.sandbox.proxy import run_local_forwarder
        port, stop = run_local_forwarder(str(proxy_unix))
        _set_proxy_env(env, port, proxy_token)
        # Apply Landlock after binding the local forwarder so child processes only connect to *port*.
        if isinstance(landlock_cfg, dict):
            ports = list(landlock_cfg.get("allowed_tcp_ports") or [])
            if port not in ports:
                ports.append(port)
            apply_landlock(
                list(landlock_cfg.get("ro_paths") or []),
                list(landlock_cfg.get("rw_paths") or []),
                restrict_net=bool(landlock_cfg.get("restrict_net")),
                allowed_tcp_ports=ports,
            )
        proc = subprocess.Popen([shell, "-lc", command], cwd=cwd, env=env, stdin=subprocess.DEVNULL)

        def _forward_sig(signum: int, _frame: Any) -> None:
            try:
                proc.send_signal(signum)
            except OSError:
                pass

        signal.signal(signal.SIGTERM, _forward_sig)
        signal.signal(signal.SIGINT, _forward_sig)
        try:
            return int(proc.wait())
        finally:
            stop.set()

    if isinstance(landlock_cfg, dict):
        apply_landlock(
            list(landlock_cfg.get("ro_paths") or []),
            list(landlock_cfg.get("rw_paths") or []),
            restrict_net=bool(landlock_cfg.get("restrict_net")),
            allowed_tcp_ports=list(landlock_cfg.get("allowed_tcp_ports") or []),
        )
    os.chdir(cwd)
    os.execvpe(shell, [shell, "-lc", command], env)
    return 127


if __name__ == "__main__":
    raise SystemExit(main())
