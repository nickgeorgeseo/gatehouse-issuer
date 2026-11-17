# An MCP client signs a user in directly

The MCP SDK's own OAuth client, the way Claude Code or Cursor would use it,
signs alice in at the issuer's `/authorize` and calls mcp-gatehouse's demo
order desk with the token. It's given nothing but the order desk's URL.

```bash
pip install -e ".[server,gatehouse]"      # in the root of a clone
python -m examples.mcp_client_login.run
```

What happens:

1. The issuer starts in dev mode, and the order desk (the one from
   [`order_desk_http`](../order_desk_http)) starts with
   `IssuerTokenVerifier` and `auth_settings(scopes=["orders:read"])`.
2. The order desk answers 401 with `resource_metadata=`; its protected
   resource metadata (RFC 9728) names the issuer and the scope it needs.
3. The SDK reads the issuer's metadata, sees PKCE (S256) and `iss`
   support, and opens `/authorize` with `resource` and the scope.
4. A stand-in browser does what alice would: signs in on the dev form and
   presses Allow on the consent page.
5. The SDK checks `iss` (RFC 9207), swaps the code with its PKCE verifier,
   and calls the tools with the token.
6. `desk-cli` isn't first-party, so its token holds only what the
   `orders:read` ceiling allows, and `act` names it (decision B15). It
   lists and reads alice's orders, and is refused the note and the cancel.
7. It prints what the SDK sent to `/authorize`, what each call returned,
   and both audit logs.

| File | |
|---|---|
| [`issuer.yaml`](issuer.yaml) | the issuer's config: two scopes and their ceilings, one pre-registered client |
| [`run.py`](run.py) | starts both servers on free ports, plays alice in the browser, and calls the tools |

`tests/test_example_mcp_client_login.py` runs the same thing and checks the
sign-in, the token and both audit logs.
