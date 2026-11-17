"""mcp-gatehouse's demo order desk, over streamable HTTP, on issuer tokens.

The orders, the desk and the business rules are the demo's own, imported
from ``mcp_gatehouse.demo``. What changes is who the caller is: instead of
a declared local user over stdio, every call carries a token the issuer
minted for this server, checked by ``IssuerTokenVerifier``, and every tool's
policy starts with ``permits()``.

Run it on its own::

    python -m examples.order_desk_http.server --issuer http://127.0.0.1:8000 --port 8001
"""

from __future__ import annotations

import argparse
from typing import Annotated, Any, Callable

from mcp.server.mcpserver import MCPServer
from mcp_gatehouse import (
    AccessTier,
    Allow,
    AuditLog,
    AuthorizationRequest,
    ConditionalWrite,
    Gatehouse,
    Load,
    Policy,
    Scope,
    terminal_approver,
)
from mcp_gatehouse.demo import Order, OrderDesk, can_cancel, describe
from pydantic import Field

from gatehouse_issuer.gatehouse import IssuerTokenVerifier, Visibility, permits, redact, visible_scope

OrderId = Annotated[str, Field(description="The order's ID, e.g. '4417'. Use list_orders to find one.")]


def all_of(*policies: Callable[[AuthorizationRequest], Any]) -> Callable[[AuthorizationRequest], Any]:
    """The first decision that isn't Allow (a Deny, or an Ask for a person), else Allow."""

    def policy(request: AuthorizationRequest) -> Any:
        for each in policies:
            decision = each(request)
            if not isinstance(decision, Allow):
                return decision
        return Allow()

    return policy


def build_server(
    *, issuer: str, resource: str, audit_path: str, approver: Callable[..., Any] = terminal_approver,
    dev: bool = True, owner_of_most: str = "alice", scopes: list[str] | None = None,
) -> MCPServer:
    verifier = IssuerTokenVerifier(issuer, resource, dev=dev)
    mcp = MCPServer(
        "gatehouse-order-desk",
        instructions="An order desk behind mcp-gatehouse, on gatehouse-issuer tokens. Every order has an owner.",
        token_verifier=verifier,
        auth=verifier.auth_settings(scopes=scopes),
    )
    # 4417-4419 are alice's; 4420 is dana's.
    desk = OrderDesk(you=owner_of_most)
    gatehouse = Gatehouse(
        mcp,
        # No local_caller: over HTTP, every caller is a verified token.
        # The approver is a person at the server (or Slack, a ticket), never
        # the agent: an agent that answers its own approval form isn't asking.
        policy=Policy(approver=approver, approval_timeout=120),
        audit=AuditLog(path=audit_path),
        consistency=ConditionalWrite(),
    )
    the_order = Load(desk.get, describe=describe)
    can_read = permits("order", "read", owner="owner")

    @gatehouse.tool(tier=AccessTier.READ, authorize=permits("order", "read"), authorize_items=can_read)
    async def list_orders(visible: Annotated[Visibility, Scope(visible_scope("order", owner="owner"))]) -> list[dict]:
        """List the orders you can see: id, customer, status, total and notes."""
        # The query uses the caller's visibility; the gate re-checks every item.
        return [redact(o, None, "order", "read", owner="owner") for o in desk.all() if visible.admits(o)]

    @gatehouse.tool(tier=AccessTier.READ, authorize=can_read)
    async def lookup_order(order_id: OrderId, order: Annotated[Order, the_order]) -> dict:
        """Look up one of your orders. Read-only."""
        return redact(order, None, "order", "read", owner="owner")

    @gatehouse.tool(tier=AccessTier.WRITE, authorize=permits("order", "note", owner="owner"))
    async def add_note(
        order_id: OrderId,
        note: Annotated[str, Field(description="Free-text note to append.")],
        order: Annotated[Order, the_order],
    ) -> str:
        """Append a note to one of your orders. Never cancels anything."""
        desk.update(order, notes=[*order.notes, note])
        return f"note added to {order.id}"

    @gatehouse.tool(
        tier=AccessTier.DESTRUCTIVE,
        authorize=all_of(permits("order", "cancel", owner="owner"), can_cancel),
    )
    async def cancel_order(order_id: OrderId, order: Annotated[Order, the_order]) -> str:
        """Cancel one of your orders. A person at the desk approves it first."""
        desk.update(order, status="cancelled")
        return f"{order.id} cancelled"

    return mcp


def main() -> None:
    import uvicorn

    parser = argparse.ArgumentParser(description="The order desk MCP server, on gatehouse-issuer tokens.")
    parser.add_argument("--issuer", default="http://127.0.0.1:8000")
    parser.add_argument("--port", type=int, default=8001)
    parser.add_argument("--audit-log", default="gatehouse-audit.jsonl")
    args = parser.parse_args()
    resource = f"http://127.0.0.1:{args.port}/mcp"
    mcp = build_server(issuer=args.issuer, resource=resource, audit_path=args.audit_log)
    uvicorn.run(mcp.streamable_http_app(), host="127.0.0.1", port=args.port, access_log=False, log_level="warning")


if __name__ == "__main__":
    main()
