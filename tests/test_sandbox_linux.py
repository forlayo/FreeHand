"""Live Linux kernel enforcement tests for bubblewrap and Landlock LSM sandboxes."""
from __future__ import annotations

import http.server
import json
import os
import socket
import sys
import threading
import time

import pytest

from freehand import sandbox
from freehand.runtime.agent import Agent
from freehand.sandbox._linux_exec import landlock_abi_version
from freehand.sandbox.linux import BubblewrapBackend, LandlockBackend
from freehand.sandbox.mcp_bridge import McpBridge
from freehand.sandbox.proxy import EgressProxy

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox enforcement tests")


def _bwrap_available() -> bool:
    ok, _ = BubblewrapBackend().available()
    return ok


def _landlock_available() -> bool:
    return landlock_abi_version() is not None


def _make_session_fixture(tmp_path):
    fh = tmp_path / "fh"
    sdir = fh / "sessions" / "s1"
    (sdir / "log" / "outputs").mkdir(parents=True)
    (sdir / ".state").mkdir(parents=True)
    (fh / "auth.json").write_text('{"access_token":"top-secret-auth"}\n', encoding="utf-8")
    (fh / "config.json").write_text('{"hooks":{"pre_bash":["echo host"]}}\n', encoding="utf-8")
    (sdir / "config.json").write_text('{"workdir":"x"}\n', encoding="utf-8")
    (sdir / "session.json").write_text('{"id":"s1"}\n', encoding="utf-8")
    (sdir / "prompt.md").write_text("prompt\n", encoding="utf-8")
    (sdir / "transcript.json").write_text('{"items":[]}\n', encoding="utf-8")
    (sdir / "log" / "outputs" / "t001_c1.txt").write_text("saved output\n", encoding="utf-8")
    work = tmp_path / "work"
    (work / ".git" / "hooks").mkdir(parents=True)
    (work / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "host.txt").write_text("do-not-modify\n", encoding="utf-8")
    return fh, sdir, work, outside


@pytest.mark.skipif(not _bwrap_available(), reason="bubblewrap (bwrap) unavailable in this environment")
def test_bwrap_workspace_isolation_transcript_and_secrets(tmp_path, monkeypatch):
    fh, sdir, work, outside = _make_session_fixture(tmp_path)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-should-be-scrubbed")
    monkeypatch.setenv("MY_CUSTOM_TOKEN", "tok-should-be-scrubbed")

    sbx = sandbox.SandboxSession(
        sandbox.parse_config({"mode": "workspace", "backend": "bwrap", "network": "off"}),
        workdir=work, session_dir=sdir, freehand_home=fh,
    )
    try:
        agent = Agent(sdir)
        agent.cfg["workdir"] = str(work)
        agent.bash_runner = sbx.run_command

        # 1. Writing inside workdir succeeds.
        res = agent.tool_bash({"command": "echo hello > file.txt && cat file.txt"}, 1)
        assert "hello" in res and "[exit 0," in res
        assert (work / "file.txt").read_text(encoding="utf-8").strip() == "hello"

        # 2. Writing outside workdir is blocked (read-only mount).
        res = agent.tool_bash({"command": f"echo pwn > {outside}/host.txt"}, 2)
        assert "[exit 0," not in res
        assert (outside / "host.txt").read_text(encoding="utf-8").strip() == "do-not-modify"

        # 3. Protected .git/hooks and .git/config inside workdir are read-only.
        res_hook = agent.tool_bash({"command": f"echo evil > {work}/.git/hooks/pre-commit"}, 3)
        assert "[exit 0," not in res_hook
        assert not (work / ".git" / "hooks" / "pre-commit").exists()
        res_gcfg = agent.tool_bash({"command": f"echo bad >> {work}/.git/config"}, 4)
        assert "[exit 0," not in res_gcfg
        assert "bad" not in (work / ".git" / "config").read_text(encoding="utf-8")

        # 4. ~/.freehand/auth.json and config.json are hidden from the sandbox.
        res_auth = agent.tool_bash({"command": f"cat {fh}/auth.json"}, 5)
        assert "top-secret-auth" not in res_auth and "[exit 0," not in res_auth
        res_cfg = agent.tool_bash({"command": f"cat {fh}/config.json"}, 6)
        assert "pre_bash" not in res_cfg and "[exit 0," not in res_cfg

        # 5. Model CAN edit transcript.json (in-place AND atomic replace) and read log/outputs.
        res_tr = agent.tool_bash({
            "command": (
                'python3 -c \'import os, pathlib; p = pathlib.Path(os.environ["FREEHAND_SESSION"]) / "transcript.json";'
                ' t = p.with_name("transcript.json.tmp"); t.write_text("{\\"items\\":[{\\"ok\\":true}]}\\n");'
                ' os.replace(t, p)\''
            )
        }, 7)
        assert "[exit 0," in res_tr
        assert json.loads((sdir / "transcript.json").read_text(encoding="utf-8")) == {"items": [{"ok": True}]}

        res_out = agent.tool_bash({"command": f"cat {sdir}/log/outputs/t001_c1.txt"}, 8)
        assert "saved output" in res_out and "[exit 0," in res_out

        # 6. Session siblings (config.json, .state) cannot be modified.
        res_scfg = agent.tool_bash({"command": f"echo bad > {sdir}/config.json"}, 9)
        assert "[exit 0," not in res_scfg
        assert (sdir / "config.json").read_text(encoding="utf-8").strip() == '{"workdir":"x"}'

        # 7. Secret environment variables are scrubbed.
        res_env = agent.tool_bash({"command": "echo KEY=$OPENAI_API_KEY TOK=$MY_CUSTOM_TOKEN"}, 10)
        assert "sk-should-be-scrubbed" not in res_env
        assert "tok-should-be-scrubbed" not in res_env
    finally:
        sbx.close()


@pytest.mark.skipif(not _bwrap_available(), reason="bubblewrap (bwrap) unavailable in this environment")
def test_bwrap_readonly_mode_blocks_workspace_writes(tmp_path):
    fh, sdir, work, _ = _make_session_fixture(tmp_path)
    sbx = sandbox.SandboxSession(
        sandbox.parse_config({"mode": "read-only", "backend": "bwrap", "network": "off"}),
        workdir=work, session_dir=sdir, freehand_home=fh,
    )
    try:
        agent = Agent(sdir)
        agent.cfg["workdir"] = str(work)
        agent.bash_runner = sbx.run_command
        res = agent.tool_bash({"command": "touch nope.txt"}, 1)
        assert "[exit 0," not in res
        assert not (work / "nope.txt").exists()
        # Writing to private $TMPDIR still works.
        res_tmp = agent.tool_bash({"command": 'echo ok > "$TMPDIR/a.txt" && cat "$TMPDIR/a.txt"'}, 2)
        assert "ok" in res_tmp and "[exit 0," in res_tmp
    finally:
        sbx.close()


@pytest.mark.skipif(not _bwrap_available(), reason="bubblewrap (bwrap) unavailable in this environment")
def test_bwrap_network_isolation_and_proxy_tunnel(tmp_path):
    fh, sdir, work, _ = _make_session_fixture(tmp_path)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"host-secret-service"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # Network off: cannot reach host 127.0.0.1 service.
        sbx = sandbox.SandboxSession(
            sandbox.parse_config({"mode": "workspace", "backend": "bwrap", "network": "off"}),
            workdir=work, session_dir=sdir, freehand_home=fh,
        )
        try:
            agent = Agent(sdir)
            agent.cfg["workdir"] = str(work)
            agent.bash_runner = sbx.run_command
            res = agent.tool_bash({
                "command": (
                    f'python3 -c "import urllib.request; '
                    f'print(urllib.request.urlopen(\'http://127.0.0.1:{port}\', timeout=2).read())"'
                )
            }, 1)
            assert "host-secret-service" not in res and "[exit 0," not in res
        finally:
            sbx.close()

        # Network allowlist over Unix-socket proxy + in-sandbox forwarder.
        bridge_dir = tmp_path / "proxy-bridge"
        bridge_dir.mkdir()
        proxy = EgressProxy(
            network_mode="allowlist",
            allowed_domains=(f"127.0.0.1:{port}",),
            unix_path=bridge_dir / "proxy.sock",
            require_auth=True,
            allow_private_for_tests=True,
        )
        endpoint = proxy.start()
        try:
            pol = sandbox.build_policy(
                sandbox.parse_config({"mode": "workspace", "backend": "bwrap", "network": "allowlist",
                                      "allowed_domains": [f"127.0.0.1:{port}"]}),
                workdir=work, session_dir=sdir, freehand_home=fh, tmpdir=tmp_path / "t",
            )
            (tmp_path / "t").mkdir(exist_ok=True)
            out_file = tmp_path / "out.txt"
            with open(out_file, "wb") as f:
                cmd = (
                    f'python3 -c "import urllib.request; '
                    f'print(urllib.request.urlopen(\'http://127.0.0.1:{port}/ok\', timeout=5).read().decode())"'
                )
                proc = BubblewrapBackend().spawn(
                    cmd,
                    work, dict(os.environ), f, pol, proxy_endpoint=endpoint, proxy_token=proxy.token,
                )
                rc = proc.wait(timeout=15)
                proc.close()
            assert rc == 0
            assert "host-secret-service" in out_file.read_text(encoding="utf-8")
        finally:
            proxy.close()
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.skipif(not _bwrap_available(), reason="bubblewrap (bwrap) unavailable in this environment")
def test_bwrap_timeout_and_cancel_kill_children(tmp_path):
    fh, sdir, work, _ = _make_session_fixture(tmp_path)
    sbx = sandbox.SandboxSession(
        sandbox.parse_config({"mode": "workspace", "backend": "bwrap", "network": "off"}),
        workdir=work, session_dir=sdir, freehand_home=fh,
    )
    try:
        agent = Agent(sdir)
        agent.cfg["workdir"] = str(work)
        agent.bash_runner = sbx.run_command
        res = agent.tool_bash({"command": "sleep 30", "timeout_s": 1}, 1)
        assert "[killed after 1s timeout]" in res

        t0 = time.monotonic()
        def _cancel_soon():
            time.sleep(0.3)
            agent.cancel()

        threading.Thread(target=_cancel_soon, daemon=True).start()
        with pytest.raises(Exception):
            agent.tool_bash({"command": "sleep 30", "timeout_s": 20}, 2)
        assert time.monotonic() - t0 < 5.0
    finally:
        sbx.close()


@pytest.mark.skipif(not _bwrap_available(), reason="bubblewrap (bwrap) unavailable in this environment")
def test_bwrap_mcp_bridge_end_to_end(tmp_path):
    fh, sdir, work, _ = _make_session_fixture(tmp_path)

    class FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

        def tools(self):
            return [{"name": "echo", "description": "Echo back", "inputSchema": {"type": "object"}}]

        def call(self, tool, arguments):
            return {"content": [{"type": "text", "text": f"bridged:{arguments.get('msg')}"}]}

    bdir = tmp_path / "mcp-bdir"
    bdir.mkdir()
    bridge = McpBridge(
        unix_path=bdir / "mcp.sock",
        servers_loader=lambda: {"demo": {"command": "fake"}},
        client_opener=lambda name, spec, timeout: FakeClient(),
    )
    endpoint = bridge.start()
    try:
        pol = sandbox.build_policy(
            sandbox.parse_config({"mode": "workspace", "backend": "bwrap", "network": "off"}),
            workdir=work, session_dir=sdir, freehand_home=fh, tmpdir=tmp_path / "t2",
        )
        (tmp_path / "t2").mkdir(exist_ok=True)
        out_file = tmp_path / "mcp_out.txt"
        env = {**os.environ, "FREEHAND_HOME": str(fh), "FREEHAND_MCP_BRIDGE": endpoint,
               "FREEHAND_MCP_TOKEN": bridge.token}
        with open(out_file, "wb") as f:
            proc = BubblewrapBackend().spawn(
                f"{sys.executable} -m freehand mcp call demo echo '{{\"msg\":\"hi\"}}'",
                work, env, f, pol, mcp_socket=bridge.socket_path,
            )
            rc = proc.wait(timeout=15)
            proc.close()
        assert rc == 0
        assert "bridged:hi" in out_file.read_text(encoding="utf-8")
    finally:
        bridge.close()


@pytest.mark.skipif(not _landlock_available(), reason="Linux Landlock LSM unavailable on this kernel")
def test_landlock_live_filesystem_and_network_enforcement(tmp_path):
    fh, sdir, work, outside = _make_session_fixture(tmp_path)
    sbx = sandbox.SandboxSession(
        sandbox.parse_config({"mode": "workspace", "backend": "landlock", "network": "off"}),
        workdir=work, session_dir=sdir, freehand_home=fh,
        backend=LandlockBackend(),
    )
    try:
        agent = Agent(sdir)
        agent.cfg["workdir"] = str(work)
        agent.bash_runner = sbx.run_command

        # Can write inside workdir.
        res = agent.tool_bash({"command": "echo ll-ok > ll.txt && cat ll.txt"}, 1)
        assert "ll-ok" in res and "[exit 0," in res
        assert (work / "ll.txt").read_text(encoding="utf-8").strip() == "ll-ok"

        # Cannot write outside workdir.
        res_out = agent.tool_bash({"command": f"echo bad > {outside}/host.txt"}, 2)
        assert "[exit 0," not in res_out
        assert (outside / "host.txt").read_text(encoding="utf-8").strip() == "do-not-modify"

        # Cannot read ~/.freehand/auth.json (excluded from Landlock RO paths).
        res_auth = agent.tool_bash({"command": f"cat {fh}/auth.json"}, 3)
        assert "top-secret-auth" not in res_auth and "[exit 0," not in res_auth

        # On ABI >= 4, TCP connect is blocked by Landlock when network == "off".
        if (landlock_abi_version() or 0) >= 4:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
                srv.bind(("127.0.0.1", 0))
                srv.listen(1)
                port = srv.getsockname()[1]
                res_net = agent.tool_bash({
                    "command": (
                        f'python3 -c "import socket; '
                        f'socket.create_connection((\'127.0.0.1\', {port}), timeout=2)"'
                    )
                }, 4)
                assert "[exit 0," not in res_net
    finally:
        sbx.close()
