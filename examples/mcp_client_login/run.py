"""An MCP client signs a user in directly, the way Claude Code or Cursor would::

    python -m examples.mcp_client_login.run

It starts the issuer (dev mode) and mcp-gatehouse's demo order desk, then
connects with the MCP SDK's own OAuth client and nothing else:

1. The order desk answers 401 with ``resource_metadata=``; its protected
   resource metadata (RFC 9728) names the issuer and the scope it needs.
2. The SDK reads the issuer's metadata, sees PKCE (S256) and ``iss``
   support, and opens ``/authorize`` with ``resource`` and the scope.
3. A stand-in browser does what alice would: signs in on the dev form and
   presses Allow on the consent page.
4. The SDK checks ``iss`` (RFC 9207), swaps the code with its PKCE
   verifier, and calls the tools with the token.

The client isn't first-party, so its token holds only what its scope's
ceiling allows, and ``act`` names it (decision B15): it can read alice's
orders, and it can't add a note or cancel one.
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any

import anyio
import httpx2
import yaml
from mcp import Client
from mcp.client.auth import OAuthClientProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import AuthorizationCodeResult, OAuthClientInformationFull, OAuthClientMetadata, OAuthToken

from gatehouse_issuer.server import build_issuer, create_app, load_config
from gatehouse_issuer.server.audit import JsonlSink

from ..order_desk_http.run import Background, free_port
from ..order_desk_http.server import build_server

HERE = Path(__file__).parent
CLIENT_ID = "desk-cli"


class Storage:
    """The SDK's token storage, with the client pre-registered in the issuer's YAML."""

    def __init__(self, redirect_uri: str) -> None:
        self.tokens: OAuthToken | None = None
        self.client = OAuthClientInformationFull(
            client_id=CLIENT_ID, redirect_uris=[redirect_uri], token_endpoint_auth_method="none",
            grant_types=["authorization_code", "refresh_token"], response_types=["code"],
        )

    async def get_tokens(self) -> OAuthToken | None:
        return self.tokens

    async def set_tokens(self, tokens: OAuthToken) -> None:
        self.tokens = tokens

    async def get_client_info(self) -> OAuthClientInformationFull | None:
        return self.client

    async def set_client_info(self, client_info: OAuthClientInformationFull) -> None:
        self.client = client_info


class StandInBrowser:
    """Plays alice: signs in on the dev form and allows the client."""

    def __init__(self, issuer_url: str, subject: str = "alice@dev", decision: str = "allow") -> None:
        self.issuer_url = issuer_url
        self.subject = subject
        self.decision = decision
        self.opened: dict[str, str] = {}
        self.consent_page = ""
        self._result: AuthorizationCodeResult | None = None

    async def open(self, url: str) -> None:
        self.opened = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        async with httpx2.AsyncClient(follow_redirects=False, timeout=10) as http:
            page = await http.get(url)
            binding = page.cookies.get("__Host-gi_authz")
            headers = {"Origin": self.issuer_url, "Cookie": f"__Host-gi_authz={binding}"}
            consent = await http.post(self.issuer_url + "/authorize/dev", headers=headers,
                                      data={"request": _handle(page.text), "subject": self.subject})
            self.consent_page = consent.text
            back = await http.post(self.issuer_url + "/authorize/consent", headers=headers,
                                   data={"request": _handle(consent.text), "decision": self.decision})
        params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(back.headers["location"]).query))
        if "code" not in params:
            raise RuntimeError(f"the sign-in didn't succeed: {params.get('error')}: {params.get('error_description')}")
        self._result = AuthorizationCodeResult(code=params["code"], state=params.get("state"), iss=params.get("iss"))

    async def callback(self) -> AuthorizationCodeResult:
        assert self._result is not None
        return self._result


def _handle(page: str) -> str:
    match = re.search(r"name=request value='([^']+)'", page)
    if match is None:
        raise RuntimeError("the sign-in page has no request handle")
    return match.group(1)


async def use_the_desk(mcp_url: str, issuer_url: str) -> dict[str, Any]:
    redirect_uri = "http://127.0.0.1:33418/callback"
    browser = StandInBrowser(issuer_url)
    storage = Storage(redirect_uri)
    auth = OAuthClientProvider(
        server_url=mcp_url,
        client_metadata=OAuthClientMetadata(client_name="Order desk CLI", redirect_uris=[redirect_uri],
                                            grant_types=["authorization_code", "refresh_token"],
                                            response_types=["code"], token_endpoint_auth_method="none"),
        storage=storage, redirect_handler=browser.open, callback_handler=browser.callback,
    )
    steps = []
    async with httpx2.AsyncClient(auth=auth, timeout=httpx2.Timeout(30, read=300)) as http:
        async with Client(streamable_http_client(mcp_url, http_client=http)) as client:
            for tool, arguments in [("list_orders", {}), ("lookup_order", {"order_id": "4417"}),
                                    ("add_note", {"order_id": "4417", "note": "from the CLI"}),
                                    ("cancel_order", {"order_id": "4417"})]:
                result = await client.call_tool(tool, arguments)
                text = json.dumps(result.structured_content) if result.structured_content is not None else \
                    " ".join(getattr(c, "text", "") for c in result.content)
                steps.append({"tool": tool, "arguments": arguments, "error": bool(result.is_error), "text": text})
    assert storage.tokens is not None
    return {"steps": steps, "authorize": browser.opened, "consent_page": browser.consent_page,
            "access_token": storage.tokens.access_token, "scope": storage.tokens.scope}


def write_config(workdir: Path, issuer_port: int, mcp_port: int) -> Path:
    text = (HERE / "issuer.yaml").read_text()
    text = text.replace("127.0.0.1:8000", f"127.0.0.1:{issuer_port}").replace("127.0.0.1:8001", f"127.0.0.1:{mcp_port}")
    path = workdir / "issuer.yaml"
    path.write_text(yaml.safe_dump(yaml.safe_load(text), sort_keys=False))
    return path


def run(*, workdir: Path, quiet: bool = False) -> dict[str, Any]:
    issuer_port, mcp_port = free_port(), free_port()
    issuer_url = f"http://127.0.0.1:{issuer_port}"
    mcp_url = f"http://127.0.0.1:{mcp_port}/mcp"
    config = load_config(write_config(workdir, issuer_port, mcp_port), dev=True)
    issuer = build_issuer(config, audit=JsonlSink(workdir / "issuer-audit.jsonl"))
    gatehouse_log = workdir / "gatehouse-audit.jsonl"
    mcp = build_server(issuer=issuer_url, resource=mcp_url, audit_path=str(gatehouse_log),
                       approver=lambda request: False, scopes=["orders:read"])
    with Background(create_app(issuer), issuer_port), Background(mcp.streamable_http_app(), mcp_port):
        outcome = anyio.run(use_the_desk, mcp_url, issuer_url)
    outcome["gatehouse"] = [json.loads(line) for line in gatehouse_log.read_text().splitlines()]
    outcome["issuer"] = [json.loads(line) for line in (workdir / "issuer-audit.jsonl").read_text().splitlines()]
    if not quiet:
        report(outcome)
    return outcome


def report(outcome: dict[str, Any]) -> None:
    opened = outcome["authorize"]
    print("\nThe MCP SDK's client opened /authorize with:")
    for key in ("client_id", "resource", "scope", "code_challenge_method", "redirect_uri"):
        print(f"  {key:<22} {opened.get(key)}")
    print(f"\nIt got a token with scope {outcome['scope']!r}, and called the order desk:")
    for step in outcome["steps"]:
        mark = "refused" if step["error"] else "ok"
        print(f"  {step['tool']}({json.dumps(step['arguments'])}): {mark}: {' '.join(step['text'].split())[:100]}")
    print("\nThe order desk's audit log (mcp-gatehouse):")
    for line in outcome["gatehouse"]:
        caller = line.get("caller", {})
        reason = f"  {line['reason']}" if "reason" in line else ""
        print(f"  {line['tool']:<13} {line['outcome']:<7} for {caller.get('subject')!r} via {caller.get('client_id')!r}{reason}")
    print("\nThe issuer's audit log:")
    for line in outcome["issuer"]:
        extra = f" act={line['act']!r}" if line.get("act") else ""
        print(f"  {line['event']:<16} sub={line.get('sub')!r} client={line.get('client_id')!r}{extra}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--workdir", help="where the config, keys and audit logs go (default: a temp dir)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING)
    for name in ("mcp", "httpx2", "httpx"):
        logging.getLogger(name).setLevel(logging.ERROR)
    workdir = Path(args.workdir) if args.workdir else Path(tempfile.mkdtemp(prefix="gatehouse-issuer-mcp-client-"))
    workdir.mkdir(parents=True, exist_ok=True)
    print(f"working in {workdir}", file=sys.stderr)
    run(workdir=workdir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
