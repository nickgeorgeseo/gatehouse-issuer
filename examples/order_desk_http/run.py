"""The whole example in one command::

    python -m examples.order_desk_http.run

It starts the issuer (dev mode) and the order desk MCP server on
127.0.0.1, signs alice in through the fake upstream, has her front end pin
a token to the one cancel she picked, hands both tokens to the support-bot
agent backend, and lets it work. Then it prints what the agent saw and
both audit trails: the order desk's (mcp-gatehouse) and the issuer's.

The order desk's approver is a person at its terminal. Without a terminal
(or with ``--approve no``) the cancel is refused, failing closed;
``--approve yes`` stands in for a person who says yes.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

import anyio

from gatehouse_issuer.client import TokenClient
from gatehouse_issuer.keys import generate_es256, jwk_thumbprint, public_jwk
from gatehouse_issuer.server import build_issuer, create_app, load_config
from gatehouse_issuer.server.audit import JsonlSink

from ..support import Background, free_port, make_workdir, print_gatehouse_log, quiet_sdk_loggers, read_jsonl, write_config
from .agent import SupportBot
from .server import build_server

HERE = Path(__file__).parent


def write_issuer_config(workdir: Path, issuer_port: int, mcp_port: int, agent_key: Any) -> Path:
    """The example's issuer.yaml, with the agent's public key. Its private key stays with the agent."""

    def add_agent_key(raw: dict[str, Any]) -> None:
        raw["agents"]["support-bot"]["jwk"] = {
            **public_jwk(agent_key), "kid": jwk_thumbprint(public_jwk(agent_key)), "alg": "ES256", "use": "sig",
        }

    return write_config(HERE / "issuer.yaml", workdir, issuer_port, mcp_port, edit=add_agent_key)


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
    config = load_config(write_issuer_config(workdir, issuer_port, mcp_port, agent_key), dev=True)
    issuer = build_issuer(config, audit=JsonlSink(workdir / "issuer-audit.jsonl"))
    gatehouse_log = workdir / "gatehouse-audit.jsonl"
    mcp = build_server(issuer=issuer_url, resource=mcp_url, audit_path=str(gatehouse_log), approver=make_approver(approve))

    with Background(create_app(issuer), issuer_port), Background(mcp.streamable_http_app(), mcp_port):
        # 1. alice signs in at her front end, which gets a token for the agent backend.
        id_token = issuer.upstream.mint("alice@dev")
        front_end = TokenClient(issuer_url, client_id="web")
        user = front_end.sign_in(id_token, resource=agent_audience)

        # 2. She picks "cancel order 4418". Her front end pins a token to that at
        #    refresh (B65): only it holds the refresh token, so the agent can't.
        picked = front_end.refresh(user.refresh_token, resource=agent_audience,
                                   authorization_details=[{"type": "order", "identifier": "4418", "actions": ["cancel"]}])

        # 3. Her token is no good at the order desk itself: it isn't for it.
        request = urllib.request.Request(mcp_url, method="POST", data=b"{}", headers={
            "Authorization": f"Bearer {user.access_token}", "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream"})
        try:
            urllib.request.urlopen(request, timeout=5)
            forwarded_status = 200
        except urllib.error.HTTPError as exc:
            forwarded_status = exc.code

        # 4. The agent backend works for her with tokens of its own.
        bot = SupportBot(issuer_url, mcp_url, agent_key)
        steps = anyio.run(bot.handle, user.access_token, picked.access_token)

    gatehouse_lines = read_jsonl(gatehouse_log)
    issuer_lines = read_jsonl(workdir / "issuer-audit.jsonl")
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

    print_gatehouse_log("\nThe order desk's audit log (mcp-gatehouse), one line per call:", gatehouse_lines)

    print("\nThe issuer's audit log:")
    for line in issuer_lines:
        who = f"sub={line.get('sub')!r} client={line.get('client_id')!r}"
        extra = ""
        if line.get("act"):
            extra += f" act={line['act']['sub']!r} for client {line.get('subject_client_id')!r}"
        if line.get("authorization_details"):
            by = f" by {line['pinned_by']}" if line.get("pinned_by") else ""
            extra += f" pinned{by}={json.dumps(line['authorization_details'])}"
        if line.get("needs_user_pin"):
            extra += f" cut={json.dumps(line['needs_user_pin'])} (needs the user's pin)"
        print(f"  {line['event']:<15} {who}{extra}  jti={line.get('jti')}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--approve", choices=["ask", "yes", "no"], default="ask",
                        help="who approves the cancel: a person at this terminal (ask), or a stand-in")
    parser.add_argument("--workdir", help="where the config, keys and audit logs go (default: a temp dir)")
    args = parser.parse_args(argv)
    quiet_sdk_loggers()
    run(workdir=make_workdir(args.workdir, "gatehouse-issuer-demo-"), approve=args.approve)
    return 0


if __name__ == "__main__":
    sys.exit(main())
