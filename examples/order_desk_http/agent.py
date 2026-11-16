"""The agent backend: it receives alice's token, never forwards it, and calls
the order desk with tokens of its own.

For each task it asks the issuer for a token whose audience is the MCP
server, whose ``act`` names the agent, and whose permissions are alice's
intersected with the agent's ceiling. For the one destructive step it asks
for a token pinned to that single order with ``authorization_details``, so
a prompt-injected "cancel 4417 too" has nothing to work with.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Sequence

import anyio
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from gatehouse_issuer.client import TokenClient


@dataclass
class Step:
    tool: str
    arguments: dict[str, Any]
    pinned_to: str | None = None
    outcome: str = ""
    text: str = ""
    error: bool = False


@dataclass
class SupportBot:
    issuer_url: str
    mcp_url: str
    private_key: Any
    client_id: str = "support-bot"
    transcript: list[Step] = field(default_factory=list)

    def _issuer(self) -> TokenClient:
        return TokenClient(self.issuer_url, client_id=self.client_id, private_key=self.private_key)

    async def token_for(self, user_token: str, details: Sequence[dict] | None = None) -> str:
        response = await anyio.to_thread.run_sync(
            lambda: self._issuer().exchange_for_agent(user_token, resource=self.mcp_url, authorization_details=details)
        )
        return response.access_token

    async def call(self, token: str, steps: Sequence[Step]) -> None:
        headers = {"Authorization": f"Bearer {token}"}
        # The SDK takes headers through the HTTP client it's given.
        async with httpx2.AsyncClient(headers=headers, timeout=httpx2.Timeout(30, read=300)) as http:
            async with Client(streamable_http_client(self.mcp_url, http_client=http)) as client:
                for step in steps:
                    result = await client.call_tool(step.tool, step.arguments)
                    step.error = bool(result.is_error)
                    if result.structured_content is not None:
                        step.text = json.dumps(result.structured_content)
                    else:
                        step.text = " ".join(getattr(c, "text", "") for c in result.content)
                    self.transcript.append(step)

    async def handle(self, user_token: str) -> list[Step]:
        """What the agent does for alice in the demo."""
        work = await self.token_for(user_token)
        await self.call(work, [
            Step("list_orders", {}),
            Step("lookup_order", {"order_id": "4417"}),
            Step("add_note", {"order_id": "4417", "note": "customer asked for a callback"}),
            Step("lookup_order", {"order_id": "4420"}),   # dana's order
            Step("cancel_order", {"order_id": "4420"}),   # dana's order
        ])
        pin = [{"type": "order", "identifier": "4418", "actions": ["cancel"]}]
        pinned = await self.token_for(user_token, pin)
        await self.call(pinned, [
            Step("cancel_order", {"order_id": "4417"}, pinned_to="4418"),  # not the order it was minted for
            Step("lookup_order", {"order_id": "4418"}, pinned_to="4418"),  # not an action it was minted for
            Step("cancel_order", {"order_id": "4418"}, pinned_to="4418"),  # the task itself
        ])
        return self.transcript
