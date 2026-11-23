"""``gatehouse-issuer``: run the issuer, manage keys, revoke sessions.

::

    gatehouse-issuer init [--port 8000] [--config issuer.yaml]   (the quickstart's dev config)
    gatehouse-issuer serve --config issuer.yaml [--dev] [--host 0.0.0.0] [--port 8000]
    gatehouse-issuer check --config issuer.yaml
    gatehouse-issuer check-resource MCP_SERVER_URL --config issuer.yaml
    gatehouse-issuer keys init|list|rotate [--now]|revoke --kid=KID|prune --config issuer.yaml
    gatehouse-issuer sessions list [MEMBER] --config issuer.yaml
    gatehouse-issuer sessions revoke SID --config issuer.yaml
    gatehouse-issuer sessions revoke-member ID --config issuer.yaml
    gatehouse-issuer members import FILE|list --config issuer.yaml   (membership: store)
    gatehouse-issuer policy export|schema SOURCE --config issuer.yaml
    gatehouse-issuer policy import|replace FILE|history --config issuer.yaml   (policy: store)
    gatehouse-issuer client-key NAME --out NAME.pem
    gatehouse-issuer dev id-token UPSTREAM_SUB [--claim k=v ...] --config issuer.yaml --dev
    gatehouse-issuer dev token UPSTREAM_SUB [--client ID] [--resource URL] --config issuer.yaml --dev
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

__all__ = ["main"]


def _when(ts: int | None) -> str:
    return "-" if ts is None else datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def _config(args: argparse.Namespace):
    from .config import ConfigError, load_config

    if not Path(args.config).exists():
        raise ConfigError(f"no config at {args.config}: pass --config PATH, or set GATEHOUSE_ISSUER_CONFIG")
    return load_config(args.config, dev=getattr(args, "dev", False))


QUICKSTART_CONFIG = """\
issuer: http://localhost:8000
upstream:
  dev: true                    # the fake IdP; only runs with --dev
audiences:
  - http://localhost:9000/mcp  # your MCP server
clients:
  web:
    type: public
    audiences: [http://localhost:9000/mcp]
groups:
  buyers: [buyer]
permission_sets:
  buyer: ["order.own.read", "-order.own.read.cost", "order.own.cancel"]
members:
  - id: alice
    sub_from_upstream: alice@dev
    groups: [buyers]
"""
"""The README quickstart's config, which ``init`` writes: a test keeps the two the same."""


def _default_config() -> str:
    return os.environ.get("GATEHOUSE_ISSUER_CONFIG", "issuer.yaml")


def cmd_init(args: argparse.Namespace) -> int:
    """Write the quickstart's config, never over a file (decision B79)."""
    if not 0 < args.port < 65536:
        return _fail(f"--port {args.port} isn't a port (1 to 65535)", 2)
    issuer = f"http://localhost:{args.port}"
    text = QUICKSTART_CONFIG.replace("issuer: http://localhost:8000", f"issuer: {issuer}", 1)
    try:
        with open(args.config, "x", encoding="utf-8") as fh:
            fh.write(text)
    except FileExistsError:
        return _fail(f"{args.config} exists; not overwriting it")
    serve = "gatehouse-issuer serve"
    if args.config != _default_config():
        serve += f" --config {args.config}"
    if args.port != 8000:
        serve += f" --port {args.port}"
    print(f"wrote {args.config}: an issuer at {issuer} with the fake IdP, one client (web) and one member "
          "(alice@dev)")
    print(f"next, to run it: {serve} --dev")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from . import build_issuer, create_app

    issuer = build_issuer(_config(args))
    parts = urllib.parse.urlsplit(issuer.config.issuer)
    said = parts.port or (443 if parts.scheme == "https" else 80)
    if parts.hostname in ("localhost", "127.0.0.1", "::1") and said != args.port:
        sys.stderr.write(f"gatehouse-issuer: warning: issuer: says port {said}, but this serves on "
                         f"{args.port}; tokens and metadata will name the wrong URL\n")
    sys.stderr.write(f"gatehouse-issuer: starting {issuer.config.issuer} on {args.host}:{args.port}\n")
    # No access log: it would record URLs, and a token must never reach a log.
    uvicorn.run(create_app(issuer), host=args.host, port=args.port, access_log=False, log_level="warning",
                proxy_headers=False, server_header=False)
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    config = _config(args)
    d = config.directory
    print(f"ok: {config.issuer}")
    print(f"  upstream: {config.upstream.kind}  audiences: {len(d.audiences)}  clients: {len(d.clients)}  "
          f"agents: {len(d.agents)}  members: {len(d.members)}  permission sets: {len(d.permission_sets)}")
    where = [name for name, on in (("members", d.members_in_store), ("policy", d.policy_in_store)) if on]
    if where:
        print(f"  in the store: {' and '.join(where)}")
    if d.catalog.enabled:
        print(f"  catalog: {len(d.catalog.resources)} resource(s); permissions are checked against it")
    if config.schema_sources:
        print(f"  schema sources: {', '.join(sorted(config.schema_sources))}")
    if config.kms_key is not None:
        print(f"  keys: Cloud KMS {config.kms_key}")
    elif config.keys_file.exists():
        print(f"  keys: {config.keys_file}")
    elif config.dev:
        print(f"  keys: {config.keys_file} (generated on the first serve, in dev mode)")
    else:
        print(f"  keys: none yet at {config.keys_file}; run gatehouse-issuer keys init before serve")
    return 0


def cmd_check_resource(args: argparse.Namespace) -> int:
    from .resource_check import check_resource

    findings = check_resource(args.url, _config(args))
    marks = {"ok": "ok     ", "warning": "warning", "problem": "PROBLEM"}
    for finding in findings:
        print(f"{marks[finding.level]}  {finding.message}")
    return 1 if any(f.level == "problem" for f in findings) else 0


def cmd_keys(args: argparse.Namespace) -> int:
    from . import key_ring
    from ..keys.localfile import LocalFileKeyBackend

    config = _config(args)
    now = int(time.time())
    if args.action == "init" and config.kms_key is None:
        LocalFileKeyBackend.initialise(config.keys_file, now=now)
        print(f"created {config.keys_file} with one signing key")
        return 0
    ring = key_ring(config)
    if args.action == "init":
        if ring.backend.records():
            return _fail("the key already has versions in the store; use keys rotate to add one")
        key = ring.backend.create(now=now, activate_at=now)
        print(f"created {key.kid} in Cloud KMS; it signs now")
        return 0
    if args.action == "list":
        for s in ring.status(now):
            print(f"{s.kid}  {s.state:<8}  activates {_when(s.activate_at)}  retires {_when(s.retire_at)}  "
                  f"unpublished {_when(s.unpublish_at)}")
    elif args.action == "rotate":
        key = ring.rotate(now, immediate=args.now)
        when = "now" if args.now else f"at {_when(key.activate_at)} (after one JWKS cache period)"
        print(f"added {key.kid}; it signs {when}")
        if args.now:
            print("emergency rotation: validators that haven't refetched the JWKS refuse new tokens until they do. "
                  "Revoke the compromised key next: gatehouse-issuer keys revoke --kid=<kid>")
    elif args.action == "revoke":
        # A kid is a base64url thumbprint, so one in 64 starts with "-", which a
        # bare positional argument would read as an option: --kid=KID always works.
        kid = args.kid_option or args.kid
        if not kid:
            return _fail("keys revoke needs a kid: gatehouse-issuer keys revoke --kid=KID", 2)
        ring.revoke(kid, now)
        print(f"revoked {kid}: it's out of the JWKS and never signs again")
    elif args.action == "prune":
        removed = ring.prune(now)
        print(f"removed {len(removed)} key(s)" + (": " + ", ".join(removed) if removed else ""))
    return 0


def cmd_sessions(args: argparse.Namespace) -> int:
    from . import store_for
    from .audit import JsonlSink, event

    config = _config(args)
    store = store_for(config)
    audit = JsonlSink(config.audit_jsonl)
    now = int(time.time())
    if args.action == "list":
        for s in store.sessions(member_id=args.target, now=now):
            print(f"{s.sid}  {s.member_id}  via {s.client_id}  since {_when(s.created_at)}  until {_when(s.expires_at)}")
        return 0
    if not args.target:
        return _fail(f"sessions {args.action} needs an ID", 2)
    if args.action == "revoke":
        session = store.session(args.target)
        if session is None or not store.revoke_session(args.target, "revoked by an administrator", now=now):
            return _fail(f"no live session {args.target}")
        audit.write(event("session_revoked", outcome="ok", reason="revoked by an administrator", by="cli",
                          sid=args.target, sub=session.member_id))
        print(f"revoked {args.target}; its access tokens expire within {config.tokens.access_seconds} s")
    elif args.action == "revoke-member":
        sids = store.revoke_member(args.target, "revoked by an administrator", now=now)
        audit.write(event("session_revoked", outcome="ok", reason="every session of a member, by an administrator",
                          by="cli", sub=args.target, count=len(sids)))
        print(f"revoked {len(sids)} session(s) of {args.target}; access tokens expire within "
              f"{config.tokens.access_seconds} s")
    return 0


def cmd_members(args: argparse.Namespace) -> int:
    """With ``membership: store``: seed the store from a YAML members list,
    checked exactly as the config's own members: would be (B19)."""
    from . import store_for
    from .config import read_yaml
    from .membership import parse_directory

    config = _config(args)
    if not config.directory.members_in_store:
        return _fail("members live in the config (membership: yaml); edit members: there", 2)
    store = store_for(config).member_store
    if args.action == "list":
        for m in store.members():
            print(f"{m.id}  upstream={m.upstream_subject}  groups={','.join(m.groups) or '-'}  org={m.org or '-'}")
        return 0
    if not args.file:
        return _fail("members import needs a YAML file with a members: list", 2)
    raw = dict(read_yaml(config.source)) if config.source else {}
    found = read_yaml(Path(args.file))
    raw["membership"] = "yaml"
    raw["members"] = found.get("members") if isinstance(found, dict) else found
    if config.directory.policy_in_store:
        # The members' groups are checked against the store's groups (B54);
        # its catalog isn't needed for that, so YAML drift doesn't stop it.
        from .policy import newest_loadable

        raw["policy"] = "yaml"
        stored = newest_loadable(store_for(config).policy_store).policy.to_document()
        raw.update({key: stored[key] for key in ("permission_sets", "groups")})
    members = parse_directory(raw, issuer=config.issuer).members
    now = int(time.time())
    created = sum(store.put_member(m, now=now) for m in members.values())
    print(f"imported {len(members)} member(s): {created} new, {len(members) - created} replaced")
    return 0


def _yaml(document) -> str:
    import yaml

    return yaml.safe_dump(document, sort_keys=False, default_flow_style=None, width=100, allow_unicode=True)


def cmd_policy(args: argparse.Namespace) -> int:
    """The policy: ``import FILE``, ``replace FILE`` and ``history`` with
    ``policy: store`` (B54), ``export`` either way, and ``schema SOURCE`` to
    print the resources a ``schema_sources`` database would give (B56)."""
    from . import store_for
    from .audit import JsonlSink, event
    from .config import read_yaml
    from .policy import describe_changes, newest_loadable, parse_policy, summarise
    from .schema_import import SchemaReadError, merged, propose, read_tables, unimported
    from .store import PolicyConflict

    config = _config(args)
    in_store = config.directory.policy_in_store
    if args.action == "schema":
        source = config.schema_sources.get(args.target or "")
        if source is None:
            names = ", ".join(sorted(config.schema_sources)) or "none are named under schema_sources:"
            return _fail(f"policy schema needs a source from schema_sources ({names})", 2)
        current = config.directory.policy
        if in_store:
            current = newest_loadable(store_for(config).policy_store).policy
        try:
            tables = read_tables(source)
        except SchemaReadError as exc:
            return _fail(str(exc))
        proposals = propose(tables, current.catalog)
        left_out = unimported(tables, current.catalog)
        used = current.named(c for _, c in config.directory.ceilings())
        resources = {p.name: merged(p, name=p.name, actions=p.actions, owner_field=p.owner_field,
                                    org_field=p.org_field, used=used.get(p.name)).to_document() for p in proposals}
        print(f"# {len(resources)} resource(s) from {source.describe()}; check the names, then add them with")
        print("# gatehouse-issuer policy import FILE (policy: store) or paste them into resources: (policy: yaml)")
        if left_out or any(p.skipped for p in proposals):
            # Comments, so the output still pastes as it is (B77).
            print("# Left out, to add by hand if you need them:")
            for table_name, why in left_out:
                print(f"#   table {table_name}: {why}")
            for p in proposals:
                if p.skipped:
                    print(f"#   from {p.table}, the column(s) {', '.join(p.skipped)}: not a usable field name")
        print(_yaml({"resources": resources}), end="")
        return 0
    if args.action == "export":
        if in_store:
            loaded = newest_loadable(store_for(config).policy_store)
            document = loaded.policy.to_document()
            print(f"# policy revision {loaded.revision}, from the store")
            if loaded.problem:
                print(f"# (the newest, {loaded.head}, doesn't load: {loaded.problem})")
        else:
            document = config.directory.policy.to_document()
            print("# the policy in the YAML")
        print(_yaml(document), end="")
        return 0
    if not in_store:
        return _fail(f"policy {args.action} is for policy: store; the policy is in the config, so edit it there", 2)
    store = store_for(config).policy_store
    if args.action == "history":
        for r in store.policy_revisions(limit=50):
            print(f"#{r.revision}  {_when(r.saved_at)}  {r.saved_by}  {r.summary}")
        return 0
    if not args.target:
        return _fail(f"policy {args.action} needs a YAML file with resources:, permission_sets: and groups:", 2)
    found = read_yaml(Path(args.target))
    if not isinstance(found, dict) or not set(found) & {"resources", "permission_sets", "groups"}:
        return _fail(f"{args.target} has no resources:, permission_sets: or groups:", 2)
    loaded = newest_loadable(store)
    if loaded.problem:
        print(f"gatehouse-issuer: {loaded.problem}; working from revision {loaded.revision}, and saving over it",
              file=sys.stderr)
    old = loaded.policy.to_document()
    if args.action == "replace":
        document = {key: found.get(key) or {} for key in ("resources", "permission_sets", "groups")}
    else:
        document = {key: {**old.get(key, {}), **(found.get(key) or {})} for key in ("resources", "permission_sets",
                                                                                    "groups")}
    new = parse_policy(document).to_document()
    lines = describe_changes(old, new)
    if not lines and loaded.head == loaded.revision:
        print(f"nothing to change; the policy stays at revision {loaded.revision}")
        return 0
    summary = summarise(lines) if lines else f"saved revision {loaded.revision} again, over one that doesn't load"
    try:
        saved = store.save_policy(new, expected=loaded.head, now=int(time.time()), by="cli", summary=summary)
    except PolicyConflict:
        return _fail("the policy changed while this ran; run it again")
    JsonlSink(config.audit_jsonl).write(event("policy_saved", outcome="ok", by="cli", revision=saved, reason=summary))
    print(f"saved revision {saved}: {summary}")
    for line in lines:
        print(f"  {line}")
    return 0


def cmd_client_key(args: argparse.Namespace) -> int:
    from cryptography.hazmat.primitives import serialization

    from ..keys import generate_es256, jwk_thumbprint, public_jwk

    out = Path(args.out)
    if out.exists():
        return _fail(f"{out} exists; not overwriting a private key")
    key = generate_es256()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    jwk = {**public_jwk(key), "kid": jwk_thumbprint(public_jwk(key)), "alg": "ES256", "use": "sig"}
    print(f"# private key for {args.name} written to {out} (keep it with the client, never in the issuer config)")
    print(f"# paste under clients.{args.name} or agents.{args.name}:")
    print("jwk: " + json.dumps(jwk))
    return 0


def cmd_dev(args: argparse.Namespace) -> int:
    from . import upstream_for
    from .upstream.dev import DevUpstream

    if not args.dev:
        return _fail("dev commands need --dev: they use the fake identity provider", 2)
    config = _config(args)
    upstream = upstream_for(config)
    if not isinstance(upstream, DevUpstream):
        return _fail("the config's upstream isn't the dev upstream (upstream: {dev: true})", 2)
    if args.dev_command == "token":
        return _dev_token(args, config, upstream.mint(args.subject))
    claims = {}
    for item in args.claim or []:
        name, _, value = item.partition("=")
        try:
            claims[name] = json.loads(value)
        except ValueError:
            claims[name] = value
    print(upstream.mint(args.subject, claims))
    return 0


def _only(kind: str, option: str, choices) -> str:
    choices = sorted(choices)
    if len(choices) != 1:
        raise ValueError(f"the config has {len(choices)} {kind}s ({', '.join(choices) or 'none'}); pick one with "
                         f"{option}")
    return choices[0]


def _dev_token(args: argparse.Namespace, config, id_token: str) -> int:
    """Sign in at the running issuer's /token, as a front end would (RFC 8693,
    an ID token for a token pair), and print the access token alone, so the
    session, refresh token and audit line are real (decision B80)."""
    import http.client
    import urllib.error

    from ..client import IssuerError, TokenClient
    from .membership import ADMIN_UI_CLIENT, PublicClient

    clients = config.directory.clients
    # The admin portal's own client isn't one to choose: only the portal signs in as it.
    client_id = args.client or _only("public client", "--client", (
        c.id for c in clients.values() if isinstance(c, PublicClient) and c.id != ADMIN_UI_CLIENT))
    resource = args.resource
    if resource is None:
        client = clients.get(client_id)
        resource = _only("audience", "--resource", client.audiences if client else config.directory.audiences)
    url = config.issuer
    try:
        pair = TokenClient(url, client_id=client_id).sign_in(id_token, resource=resource)
    except IssuerError as exc:
        if exc.error == "error" and not exc.description:  # not an OAuth error body: not the issuer
            return _fail(f"{url} answered HTTP {exc.status} without an OAuth error; something else seems to be "
                         "on that port")
        return _fail(f"the issuer refused: {exc.error}" + (f": {exc.description}" if exc.description else ""))
    except (http.client.HTTPException, ValueError, KeyError, TypeError):
        return _fail(f"{url} didn't answer like the issuer; something else seems to be on that port")
    except (urllib.error.URLError, OSError) as exc:
        if isinstance(getattr(exc, "reason", exc), (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            # Something took the connection and dropped it: not the issuer, but not nothing either.
            return _fail(f"{url} didn't answer like the issuer; something else seems to be on that port")
        return _fail(f"nothing answered at {url}; is `gatehouse-issuer serve --dev` running?")
    print(pair.access_token)
    return 0


def _fail(message: str, code: int = 1) -> int:
    print(f"gatehouse-issuer: {message}", file=sys.stderr)
    return code


def main(argv: list[str] | None = None) -> int:
    from .. import __version__

    parser = argparse.ArgumentParser(prog="gatehouse-issuer", description="A token issuer for mcp-gatehouse "
                                     "and any service that validates JWTs.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    def config_option(p: argparse.ArgumentParser, what: str = "the config file") -> None:
        p.add_argument("--config", "-c", metavar="PATH", default=_default_config(),
                       help=f"{what} (default: $GATEHOUSE_ISSUER_CONFIG, else issuer.yaml)")

    def command(name: str, summary: str, *, config: bool = True, **kwargs) -> argparse.ArgumentParser:
        p = sub.add_parser(name, help=summary, description=summary[0].upper() + summary[1:] + ".", **kwargs)
        if config:
            config_option(p)
            p.add_argument("--dev", action="store_true",
                           help="dev mode: generated keys, the fake identity provider, every token marked dev")
        return p

    init = command("init", "write the quickstart's dev-mode config, to try the issuer", config=False, epilog=(
        "It's the README quickstart's issuer.yaml: the fake identity provider, one public client (web), one MCP "
        "server (http://localhost:9000/mcp) and one member, alice (alice@dev). It never overwrites a file."))
    config_option(init, "where to write it")
    init.add_argument("--port", type=int, default=8000, help="the issuer's port, in issuer: (default: 8000); "
                      "serve takes the same --port")
    init.set_defaults(fn=cmd_init)

    serve = command("serve", "run the issuer")
    serve.add_argument("--host", default="127.0.0.1", help="the address to listen on (default: 127.0.0.1)")
    serve.add_argument("--port", type=int, default=8000, help="the port to listen on (default: 8000); "
                       "it must be the port in issuer:")
    serve.set_defaults(fn=cmd_serve)

    command("check", "load and check the config, and say whether the signing key is there").set_defaults(fn=cmd_check)

    check_resource = command("check-resource", "check an MCP server's protected resource metadata against this issuer")
    check_resource.add_argument("url", help="the MCP server's resource URL, e.g. https://mcp.example.com/mcp")
    check_resource.set_defaults(fn=cmd_check_resource)

    keys = command("keys", "manage the signing keys", epilog=(
        "init: create the first key. list: every key and when it changes state. "
        "rotate: add a key that signs after one JWKS cache period (--now: at once, for an emergency). "
        "revoke --kid=KID: take a key out of the JWKS. prune: drop keys no live token can need."))
    keys.add_argument("action", choices=["init", "list", "rotate", "revoke", "prune"])
    keys.add_argument("kid", nargs="?", help="for revoke; use --kid=KID when the kid starts with -")
    keys.add_argument("--kid", dest="kid_option", metavar="KID", help="for revoke: the key to revoke")
    keys.add_argument("--now", action="store_true", help="rotate: sign with the new key at once (emergency)")
    keys.set_defaults(fn=cmd_keys)

    sessions = command("sessions", "list or revoke sessions", epilog=(
        "list [MEMBER]: live sessions. revoke SID: end one session. revoke-member MEMBER: end every session "
        "of a member. Refreshes stop at once; access tokens already out expire within tokens.access_seconds."))
    sessions.add_argument("action", choices=["list", "revoke", "revoke-member"])
    sessions.add_argument("target", nargs="?", help="a session ID, or a member ID")
    sessions.set_defaults(fn=cmd_sessions)

    members = command("members", "manage members kept in the store (membership: store)", epilog=(
        "import FILE: add or replace the members a YAML file lists under members:. list: every member."))
    members.add_argument("action", choices=["import", "list"])
    members.add_argument("file", nargs="?", help="for import: a YAML file with a members: list")
    members.set_defaults(fn=cmd_members)

    policy = command("policy", "the resource catalog, permission sets and groups", epilog=(
        "export: print the policy as YAML. schema SOURCE: print the resources a database named under "
        "schema_sources would give. With policy: store: import FILE adds or replaces the resources, permission "
        "sets and groups the file names; replace FILE makes the file the whole policy (export, edit, replace); "
        "history: the newest revisions."))
    policy.add_argument("action", choices=["import", "replace", "export", "history", "schema"])
    policy.add_argument("target", nargs="?", help="for import and replace: a YAML file; for schema: a "
                        "schema_sources name")
    policy.set_defaults(fn=cmd_policy)

    client_key = command("client-key", "make a key pair for an agent or service client, and print its JWK",
                         config=False)
    client_key.add_argument("name", help="the client or agent ID, as in the config")
    client_key.add_argument("--out", required=True, metavar="PATH", help="where to write the private key (PEM)")
    client_key.set_defaults(fn=cmd_client_key)

    dev = command("dev", "dev-mode helpers", config=False)
    dev_sub = dev.add_subparsers(dest="dev_command", required=True, metavar="COMMAND")
    id_token = dev_sub.add_parser("id-token", help="print an ID token from the fake identity provider",
                                  description="Print an ID token from the fake identity provider, to exchange at /token.")
    config_option(id_token)
    id_token.add_argument("--dev", action="store_true", help="required: this uses the fake identity provider")
    id_token.add_argument("subject", help="the upstream subject: a member's sub_from_upstream, e.g. alice@dev")
    id_token.add_argument("--claim", action="append", metavar="NAME=VALUE",
                          help="an extra claim (JSON values allowed); repeat for more")
    id_token.set_defaults(fn=cmd_dev)
    token = dev_sub.add_parser("token", help="sign in at the running issuer and print the access token",
                               description="Sign a user in at the running issuer, with an ID token from the fake "
                               "identity provider exchanged at its /token, and print the access token alone: "
                               "export ACCESS_TOKEN=$(gatehouse-issuer dev token alice@dev --dev).")
    config_option(token)
    token.add_argument("--dev", action="store_true", help="required: this uses the fake identity provider")
    token.add_argument("subject", help="the upstream subject: a member's sub_from_upstream, e.g. alice@dev")
    token.add_argument("--client", metavar="ID", help="the public client to sign in as (default: the config's "
                       "only one)")
    token.add_argument("--resource", metavar="URL", help="the audience to ask for (default: the client's only one)")
    token.set_defaults(fn=cmd_dev)

    args = parser.parse_args(argv)
    from .config import ConfigError
    from ..keys.localfile import KeyFileError

    try:
        return args.fn(args)
    except KeyError as exc:
        # str() of a KeyError is its repr: say the message, not a quoted one.
        return _fail(str(exc.args[0]) if exc.args else "not found")
    except (ConfigError, KeyFileError, RuntimeError, ValueError) as exc:
        return _fail(str(exc))
    except OSError as exc:
        where = f": {exc.filename}" if exc.filename else ""
        return _fail(f"{exc.strerror or exc}{where}")


if __name__ == "__main__":
    sys.exit(main())
