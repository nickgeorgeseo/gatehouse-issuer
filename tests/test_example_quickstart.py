"""The README quickstart's step 5, run as the README shows it: its
server.py in front of the issuer, and its call.py as alice, with a token
from ``dev token``'s exchange."""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip("mcp_gatehouse")

from examples.support import Background, free_port  # noqa: E402
from gatehouse_issuer.client import TokenClient  # noqa: E402
from gatehouse_issuer.server import build_issuer, create_app, load_config  # noqa: E402
from gatehouse_issuer.server.cli import QUICKSTART_CONFIG  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
HERE = ROOT / "examples" / "quickstart"


@pytest.mark.parametrize("name", ["server.py", "call.py"])
def test_the_readme_shows_each_file_as_it_is(name):
    readme = (ROOT / "README.md").read_text()
    assert re.search(rf"[Ss]ave this as `{re.escape(name)}`", readme)
    assert "```python\n" + (HERE / name).read_text() + "```" in readme


def wait_for(port: int, proc: subprocess.Popen) -> None:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        assert proc.poll() is None, proc.stderr.read() if proc.stderr else "the server exited"
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise AssertionError(f"nothing listening on {port}")


@pytest.fixture(scope="module")
def ran(tmp_path_factory):
    work = tmp_path_factory.mktemp("quickstart")
    issuer_port, mcp_port = free_port(), free_port()

    def moved(text: str) -> str:
        return (text.replace("localhost:8000", f"localhost:{issuer_port}")
                    .replace("localhost:9000", f"localhost:{mcp_port}").replace("port=9000", f"port={mcp_port}"))

    (work / "issuer.yaml").write_text(moved(QUICKSTART_CONFIG))
    for name in ("server.py", "call.py"):
        (work / name).write_text(moved((HERE / name).read_text()))
    issuer = build_issuer(load_config(work / "issuer.yaml", dev=True))
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    with Background(create_app(issuer), issuer_port):
        token = TokenClient(f"http://localhost:{issuer_port}", client_id="web").sign_in(
            issuer.upstream.mint("alice@dev"), resource=f"http://localhost:{mcp_port}/mcp").access_token
        server = subprocess.Popen([sys.executable, "server.py"], cwd=work, env=env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            wait_for(mcp_port, server)
            call = subprocess.run([sys.executable, "call.py"], cwd=work, env={**env, "ACCESS_TOKEN": token},
                                  capture_output=True, text=True, timeout=60)
        finally:
            server.terminate()
            server.wait(timeout=10)
    assert call.returncode == 0, call.stderr
    return {"out": call.stdout,
            "audit": [json.loads(line) for line in (work / "audit.jsonl").read_text().splitlines()]}


def test_call_py_prints_what_the_readme_says(ran):
    """alice reads her own order without cost, and is refused dana's 4420 both ways."""
    readme = (ROOT / "README.md").read_text()
    printed = re.search(r"`python call.py` prints:\n\n```\n(.*?)```", readme, re.S).group(1)
    assert ran["out"] == printed
    assert "cost" not in ran["out"]


def test_the_audit_log_says_who_and_why(ran):
    assert [(line["tool"], line["outcome"], line.get("reason")) for line in ran["audit"]] == [
        ("lookup_order", "ok", None),
        ("lookup_order", "denied", "policy: has order.own.read; order 4420 belongs to someone else"),
        ("cancel_order", "denied", "policy: has order.own.cancel; order 4420 belongs to someone else"),
    ]
    for line in ran["audit"]:
        assert line["caller"]["subject"] == "alice" and line["caller"]["client_id"] == "web"
