from dataclasses import dataclass
from typing import Annotated

from mcp.server.mcpserver import MCPServer
from mcp_gatehouse import AccessTier, AuditLog, ConditionalWrite, Gatehouse, Load, Policy, terminal_approver

from gatehouse_issuer.gatehouse import IssuerTokenVerifier, permits, redact


@dataclass
class Order:      # your app's own record
    id: str
    owner: str    # the member who owns it: the "own" in order.own.read
    status: str
    total: int
    cost: int     # what it cost you: buyers have -order.own.read.cost


ORDERS = {"4417": Order("4417", "alice", "open", 812, 530), "4420": Order("4420", "dana", "open", 99, 61)}


def load_order(order_id: str) -> Order | None:
    return ORDERS.get(order_id)


verifier = IssuerTokenVerifier("http://localhost:8000", "http://localhost:9000/mcp", dev=True)
mcp = MCPServer("orders", token_verifier=verifier, auth=verifier.auth_settings())
gatehouse = Gatehouse(mcp, policy=Policy(approver=terminal_approver),
                      audit=AuditLog(path="audit.jsonl"), consistency=ConditionalWrite())


@gatehouse.tool(tier=AccessTier.READ, authorize=permits("order", "read", owner="owner"))
def lookup_order(order_id: str, order: Annotated[Order, Load(load_order)]) -> dict:
    """Look up one of your orders."""
    return redact(order, None, "order", "read", owner="owner")   # drops cost


@gatehouse.tool(tier=AccessTier.DESTRUCTIVE, authorize=permits("order", "cancel", owner="owner"))
def cancel_order(order_id: str, order: Annotated[Order, Load(load_order)]) -> str:
    """Cancel one of your orders, once a person at this server's terminal says yes."""
    order.status = "cancelled"
    return f"{order.id} cancelled"


mcp.run(transport="streamable-http", port=9000)
