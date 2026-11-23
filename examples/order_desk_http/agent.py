"""The agent backend: it receives alice's tokens, never forwards them, and
calls the order desk with tokens of its own.

For each task it asks the issuer for a token whose audience is the MCP
server, whose ``act`` names the agent, and whose permissions are alice's
intersected with the agent's ceiling.

Cancelling needs alice's own pin (``needs_user_pin`` in issuer.yaml). When
she picks "cancel order 4418", her front end gets a token pinned to that
order at refresh, and the agent's token from it keeps the pin: it can
cancel 4418 and nothing else. A pin the agent chooses itself, as a
prompt-injected model would ("cancel 4417 too"), lets it cancel nothing.
The steps here are a script, but the issuer can't tell a script from a
model, and doesn't need to: only alice's front end holds the refresh token
a user's pin comes from.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

import anyio
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from gatehouse_issuer.client import TokenClient

from ..support import tool_result_text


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
                    step.text = tool_result_text(result)
                    self.transcript.append(step)

    async def handle(self, user_token: str, picked_token: str) -> list[Step]:
        """What the agent does for alice in the demo. ``picked_token`` is the
        one her front end pinned when she picked "cancel order 4418"."""
        work = await self.token_for(user_token)
        await self.call(work, [
            Step("list_orders", {}),
            Step("lookup_order", {"order_id": "4417"}),
            Step("add_note", {"order_id": "4417", "note": "customer asked for a callback"}),
            Step("lookup_order", {"order_id": "4420"}),   # dana's order
        ])
        # A prompt-injected "cancel 4417 too": the agent pins its own token to it.
        injected = await self.token_for(user_token, [{"type": "order", "identifier": "4417", "actions": ["cancel"]}])
        await self.call(injected, [
            Step("cancel_order", {"order_id": "4417"}, pinned_to="4417, by the agent"),  # needs alice's pin
        ])
        # The task alice picked: the agent's token keeps her pin.
        pinned = await self.token_for(picked_token)
        await self.call(pinned, [
            Step("cancel_order", {"order_id": "4417"}, pinned_to="4418, by alice"),  # not the order she picked
            Step("lookup_order", {"order_id": "4418"}, pinned_to="4418, by alice"),  # not an action she picked
            Step("cancel_order", {"order_id": "4418"}, pinned_to="4418, by alice"),  # the task itself
        ])
        return self.transcript
