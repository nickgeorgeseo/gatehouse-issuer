# Embed it in your own app

`gatehouse-issuer serve` is a few lines over the library. To run the issuer
in your own process, with hooks (here `agreement_v3`, from [admission
hooks](production.md#admission-hooks)) and an audit sink in code:

```python
import logging
import uvicorn
from gatehouse_issuer.server import CallableSink, build_issuer, create_app, load_config

config = load_config("issuer.yaml")   # load_config("issuer.yaml", dev=True) for the dev upstream
issuer = build_issuer(config, hooks=[agreement_v3], audit=CallableSink(logging.getLogger("issuer.audit").info))
app = create_app(issuer)              # a Starlette app
uvicorn.run(app, host="127.0.0.1", port=8000, access_log=False, log_level="warning",
            proxy_headers=False, server_header=False)
```

`hooks=` adds to the hooks the config names. `audit=` replaces the config's
`audit.jsonl`: `CallableSink` hands each event to a function, and
`JsonlSink("issuer-audit.jsonl")` appends JSON lines to a file. `store=` and
`upstream=` take your own store and identity provider in the same way: the
protocols are exported from `gatehouse_issuer.server`, and
[`server/store.py`](../src/gatehouse_issuer/server/store.py) says which parts of
a store each feature needs.

Those are the CLI's uvicorn settings. The access log is off because it
records URLs, and a token must never reach a log. Proxy headers are off
because the issuer reads `X-Forwarded-For` itself, and only from
`trusted_proxies`. And no `Server` header names the software.

Mounted under a path, `issuer:` includes the path (`https://example.com/auth`
for `Mount("/auth", app)`), and every endpoint is below it, the metadata at
`/auth/.well-known/oauth-authorization-server` included. RFC 8414 puts the
metadata at `/.well-known/oauth-authorization-server/auth`, outside the
mount, so the host app routes that path itself:

```python
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route

async def issuer_metadata(request):
    return JSONResponse(issuer.metadata())

host = Starlette(routes=[Route("/.well-known/oauth-authorization-server/auth", issuer_metadata),
                         Mount("/auth", app=app)])
```
