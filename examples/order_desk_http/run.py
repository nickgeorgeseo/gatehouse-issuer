"""The whole example in one command::

    python -m examples.order_desk_http.run

It starts the issuer (dev mode) and the order desk MCP server on
127.0.0.1, signs alice in through the fake upstream, hands her token to
the support-bot agent backend, and lets it work. Then it prints what the
agent saw and both audit trails: the order desk's (mcp-gatehouse) and the
issuer's.

The order desk's approver is a person at its terminal. Without a terminal
(or with ``--approve no``) the cancel is refused, failing closed;
``--approve yes`` stands in for a person who says yes.
"""

from __future__ import annotations

import argparse
import json
import logging
import socket
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable

import anyio
import uvicorn
import yaml

from gatehouse_issuer.client import TokenClient
from gatehouse_issuer.keys import generate_es256, jwk_thumbprint, public_jwk
from gatehouse_issuer.server import build_issuer, create_app, load_config
from gatehouse_issuer.server.audit import JsonlSink

from .agent import SupportBot
from .server import build_server

HERE = Path(__file__).parent


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Background:
    """A uvicorn server on a thread, for the length of the demo."""

    def __init__(self, app: Any, port: int) -> None:
        config = uvicorn.Config(app, host="127.0.0.1", port=port, access_log=False, log_level="warning", lifespan="on")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> Background:
        self.thread.start()
        deadline = time.monotonic() + 10
        while not self.server.started:
            if time.monotonic() > deadline or not self.thread.is_alive():
                raise RuntimeError("a demo server didn't start")
            time.sleep(0.02)
        return self

    def __exit__(self, *exc: Any) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)


def write_config(workdir: Path, issuer_port: int, mcp_port: int, agent_key: Any) -> Path:
    text = (HERE / "issuer.yaml").read_text()
    text = text.replace("127.0.0.1:8000", f"127.0.0.1:{issuer_port}").replace("127.0.0.1:8001", f"127.0.0.1:{mcp_port}")
    raw = yaml.safe_load(text)
    raw["agents"]["support-bot"]["jwk"] = {
        **public_jwk(agent_key), "kid": jwk_thumbprint(public_jwk(agent_key)), "alg": "ES256", "use": "sig",
    }
    path = workdir / "issuer.yaml"
    path.write_text(yaml.safe_dump(raw, sort_keys=False))
    return path


def make_approver(mode: str) -> Callable[..., bool]:
    from mcp_gatehouse import terminal_approver

    if mode == "ask":
        return terminal_approver

    def stand_in(request: Any) -> bool:
        caller = request.caller
        print(f"  [approver] {request.tool} {request.arguments} for {caller.subject!r} via {caller.client_id!r}: "
              f"{'approved' if mode == 'yes' else 'refused'} (--approve {mode})")
        return mode == "yes"

    return stand_in


def run(*, workdir: Path, approve: str = "ask", issuer_port: int | None = None, mcp_port: int | None = None,
        quiet: bool = False) -> dict[str, Any]:
    issuer_port = issuer_port or free_port()
    mcp_port = mcp_port or free_port()
    issuer_url = f"http://127.0.0.1:{issuer_port}"
    mcp_url = f"http://127.0.0.1:{mcp_port}/mcp"
    agent_audience = "http://127.0.0.1:8100"

    agent_key = generate_es256()
    config = load_config(write_config(workdir, issuer_port, mcp_port, agent_key), dev=True)
    issuer = build_issuer(config, audit=JsonlSink(workdir / "issuer-audit.jsonl"))
    gatehouse_log = workdir / "gatehouse-audit.jsonl"
    mcp = build_server(issuer=issuer_url, resource=mcp_url, audit_path=str(gatehouse_log), approver=make_approver(approve))

    with Background(create_app(issuer), issuer_port), Background(mcp.streamable_http_app(), mcp_port):
        # 1. alice signs in at her front end, which gets a token for the agent backend.
        id_token = issuer.upstream.mint("alice@dev")
        user = TokenClient(issuer_url, client_id="web").sign_in(id_token, resource=agent_audience)

        # 2. Her token is no good at the order desk itself: it isn't for it.
        request = urllib.request.Request(mcp_url, method="POST", data=b"{}", headers={
            "Authorization": f"Bearer {user.access_token}", "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream"})
        try:
            urllib.request.urlopen(request, timeout=5)
            forwarded_status = 200
        except urllib.error.HTTPError as exc:
            forwarded_status = exc.code

        # 3. The agent backend works for her with tokens of its own.
        bot = SupportBot(issuer_url, mcp_url, agent_key)
        steps = anyio.run(bot.handle, user.access_token)

    gatehouse_lines = [json.loads(line) for line in gatehouse_log.read_text().splitlines()]
    issuer_lines = [json.loads(line) for line in (workdir / "issuer-audit.jsonl").read_text().splitlines()]
    if not quiet:
        report(steps, forwarded_status, gatehouse_lines, issuer_lines)
    return {"steps": steps, "forwarded_status": forwarded_status, "gatehouse": gatehouse_lines, "issuer": issuer_lines}


def report(steps, forwarded_status, gatehouse_lines, issuer_lines) -> None:
    print(f"\nalice's own token, sent straight to the order desk: HTTP {forwarded_status} (it was minted for the agent)\n")
    print("What the agent saw:")
    for step in steps:
        pin = f" [token pinned to {step.pinned_to}]" if step.pinned_to else ""
        mark = "refused" if step.error else "ok"
        text = " ".join(step.text.split())
        print(f"  {step.tool}({json.dumps(step.arguments)}){pin}: {mark}: {text[:110]}")

    print("\nThe order desk's audit log (mcp-gatehouse), one line per call:")
    for line in gatehouse_lines:
        caller = line.get("caller", {})
        reason = f"  {line['reason']}" if "reason" in line else ""
        print(f"  {line['tool']:<13} {line['outcome']:<7} for {caller.get('subject')!r} via {caller.get('client_id')!r}{reason}")

    print("\nThe issuer's audit log:")
    for line in issuer_lines:
        who = f"sub={line.get('sub')!r} client={line.get('client_id')!r}"
        extra = ""
        if line.get("act"):
            extra += f" act={line['act']['sub']!r} for client {line.get('subject_client_id')!r}"
        if line.get("authorization_details"):
            extra += f" pinned={json.dumps(line['authorization_details'])}"
        print(f"  {line['event']:<15} {who}{extra}  jti={line.get('jti')}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--approve", choices=["ask", "yes", "no"], default="ask",
                        help="who approves the cancel: a person at this terminal (ask), or a stand-in")
    parser.add_argument("--workdir", help="where the config, keys and audit logs go (default: a temp dir)")
    args = parser.parse_args(argv)
    # The SDK and its HTTP client log every request at INFO; the demo prints its own story.
    logging.basicConfig(level=logging.WARNING)
    for name in ("mcp", "httpx2", "httpx"):
        logging.getLogger(name).setLevel(logging.ERROR)
    if args.workdir:
        workdir = Path(args.workdir)
        workdir.mkdir(parents=True, exist_ok=True)
    else:
        workdir = Path(tempfile.mkdtemp(prefix="gatehouse-issuer-demo-"))
    print(f"working in {workdir}", file=sys.stderr)
    run(workdir=workdir, approve=args.approve)
    return 0


if __name__ == "__main__":
    sys.exit(main())
