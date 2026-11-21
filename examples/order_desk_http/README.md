# The order desk, over HTTP, on issuer tokens

mcp-gatehouse's demo order desk (the same orders, the same business rules,
imported from `mcp_gatehouse.demo`) served over streamable HTTP. Callers
are verified tokens from gatehouse-issuer, not a declared local user, and
an agent backend does the work for alice.

```bash
pip install "gatehouse-issuer[server,gatehouse]"
python -m examples.order_desk_http.run            # a person approves the cancel at this terminal
python -m examples.order_desk_http.run --approve yes   # or a stand-in says yes
```

What happens:

1. The issuer starts in dev mode, and the order desk starts with
   `IssuerTokenVerifier` and a `permits()` policy on every tool. Orders
   4417-4419 are alice's; 4420 is dana's.
2. alice signs in through the fake upstream. Her front end (`web`) gets a
   token for the agent backend's audience, not the order desk's: sent
   straight to the order desk, it gets a 401.
3. She picks "cancel order 4418". Her front end refreshes with
   `authorization_details` naming it, and gets a second token pinned to
   that one cancel. Only the front end holds the refresh token, so this pin
   is hers, never the agent's.
4. The agent backend (`support-bot`) exchanges her first token for one
   whose audience is the order desk, with `act` naming the agent and
   permissions capped by its ceiling. It lists her orders (4420 isn't
   among them, and the internal `version` field is redacted), reads and
   notes 4417, and is refused 4420.
5. Its config says cancelling needs the user's pin (`needs_user_pin`). So
   when it pins a token to cancelling 4417 itself, as a prompt-injected
   model would, that token can't cancel anything.
6. The token it gets from her pinned one keeps her pin. It can't cancel
   4417, can't even read 4418, and can cancel 4418, once a person at the
   desk approves.
7. It prints both audit logs: the order desk's, where every line is
   "alice via support-bot" with the policy's reason for each refusal, and
   the issuer's, which ties alice, her `web` session and the agent
   together, and says who pinned each token and what `needs_user_pin` cut.

| File | |
|---|---|
| [`issuer.yaml`](issuer.yaml) | the issuer's config: one front end, one agent that needs the user's pin to cancel, one permission set |
| [`server.py`](server.py) | the order desk MCP server |
| [`agent.py`](agent.py) | the agent backend |
| [`run.py`](run.py) | starts both servers on free ports and runs the story |

`tests/test_example_order_desk_http.py` runs the same thing and checks every line.
