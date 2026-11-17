"""``gatehouse-issuer``: run the issuer, manage keys, revoke sessions.

::

    gatehouse-issuer serve --config issuer.yaml [--dev] [--host 0.0.0.0] [--port 8000]
    gatehouse-issuer check --config issuer.yaml
    gatehouse-issuer check-resource MCP_SERVER_URL --config issuer.yaml
    gatehouse-issuer keys init|list|rotate [--now]|revoke --kid=KID|prune --config issuer.yaml
    gatehouse-issuer sessions list [--member ID] --config issuer.yaml
    gatehouse-issuer sessions revoke SID --config issuer.yaml
    gatehouse-issuer sessions revoke-member ID --config issuer.yaml
    gatehouse-issuer members import FILE|list --config issuer.yaml   (membership: store)
    gatehouse-issuer client-key NAME --out NAME.pem
    gatehouse-issuer dev id-token UPSTREAM_SUB [--claim k=v ...] --config issuer.yaml --dev
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

__all__ = ["main"]


def _when(ts: int | None) -> str:
    return "-" if ts is None else datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def _config(args: argparse.Namespace):
    from .config import load_config

    return load_config(args.config, dev=getattr(args, "dev", False))


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from . import build_issuer, create_app

    issuer = build_issuer(_config(args))
    sys.stderr.write(f"gatehouse-issuer: {issuer.config.issuer} listening on {args.host}:{args.port}\n")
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
            print("the key already has versions in the store; use keys rotate to add one", file=sys.stderr)
            return 1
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
            print("keys revoke needs a kid: gatehouse-issuer keys revoke --kid=KID", file=sys.stderr)
            return 2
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
        print(f"sessions {args.action} needs an ID", file=sys.stderr)
        return 2
    if args.action == "revoke":
        session = store.session(args.target)
        if session is None or not store.revoke_session(args.target, "revoked by an administrator", now=now):
            print(f"no live session {args.target}", file=sys.stderr)
            return 1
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
    from .config import _read_yaml
    from .membership import parse_directory

    config = _config(args)
    if not config.directory.members_in_store:
        print("members live in the config (membership: yaml); edit members: there", file=sys.stderr)
        return 2
    store = store_for(config).member_store
    if args.action == "list":
        for m in store.members():
            print(f"{m.id}  upstream={m.upstream_subject}  groups={','.join(m.groups) or '-'}  org={m.org or '-'}")
        return 0
    if not args.file:
        print("members import needs a YAML file with a members: list", file=sys.stderr)
        return 2
    raw = dict(_read_yaml(config.source)) if config.source else {}
    found = _read_yaml(Path(args.file))
    raw["membership"] = "yaml"
    raw["members"] = found.get("members") if isinstance(found, dict) else found
    members = parse_directory(raw, issuer=config.issuer).members
    now = int(time.time())
    created = sum(store.put_member(m, now=now) for m in members.values())
    print(f"imported {len(members)} member(s): {created} new, {len(members) - created} replaced")
    return 0


def cmd_client_key(args: argparse.Namespace) -> int:
    from cryptography.hazmat.primitives import serialization

    from ..keys import generate_es256, jwk_thumbprint, public_jwk

    out = Path(args.out)
    if out.exists():
        print(f"{out} exists; not overwriting a private key", file=sys.stderr)
        return 1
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
        print("dev commands need --dev", file=sys.stderr)
        return 2
    config = _config(args)
    upstream = upstream_for(config)
    if not isinstance(upstream, DevUpstream):
        print("the config's upstream isn't the dev upstream (upstream: {dev: true})", file=sys.stderr)
        return 2
    claims = {}
    for item in args.claim or []:
        name, _, value = item.partition("=")
        try:
            claims[name] = json.loads(value)
        except ValueError:
            claims[name] = value
    print(upstream.mint(args.subject, claims))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gatehouse-issuer", description="A token issuer for mcp-gatehouse.")
    sub = parser.add_subparsers(dest="command", required=True)

    def with_config(p: argparse.ArgumentParser) -> argparse.ArgumentParser:
        p.add_argument("--config", "-c", default=os.environ.get("GATEHOUSE_ISSUER_CONFIG", "issuer.yaml"))
        p.add_argument("--dev", action="store_true", help="dev mode: generated keys, the fake upstream, tokens marked dev")
        return p

    serve = with_config(sub.add_parser("serve", help="run the issuer"))
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.set_defaults(fn=cmd_serve)

    with_config(sub.add_parser("check", help="load and validate the config")).set_defaults(fn=cmd_check)

    check_resource = with_config(sub.add_parser(
        "check-resource", help="check an MCP server's protected resource metadata against this issuer"))
    check_resource.add_argument("url", help="the MCP server's resource URL, e.g. https://mcp.example.com/mcp")
    check_resource.set_defaults(fn=cmd_check_resource)

    keys = with_config(sub.add_parser("keys", help="signing keys"))
    keys.add_argument("action", choices=["init", "list", "rotate", "revoke", "prune"])
    keys.add_argument("kid", nargs="?", help="for revoke; use --kid=KID when the kid starts with -")
    keys.add_argument("--kid", dest="kid_option", metavar="KID", help="for revoke: the key to revoke")
    keys.add_argument("--now", action="store_true", help="rotate: sign with the new key at once (emergency)")
    keys.set_defaults(fn=cmd_keys)

    sessions = with_config(sub.add_parser("sessions", help="list or revoke sessions"))
    sessions.add_argument("action", choices=["list", "revoke", "revoke-member"])
    sessions.add_argument("target", nargs="?", help="a session ID, or a member ID")
    sessions.set_defaults(fn=cmd_sessions)

    members = with_config(sub.add_parser("members", help="members in the store (membership: store)"))
    members.add_argument("action", choices=["import", "list"])
    members.add_argument("file", nargs="?", help="for import: a YAML file with a members: list")
    members.set_defaults(fn=cmd_members)

    client_key = sub.add_parser("client-key", help="make a key pair for an agent or service client")
    client_key.add_argument("name")
    client_key.add_argument("--out", required=True)
    client_key.set_defaults(fn=cmd_client_key)

    dev = sub.add_parser("dev", help="dev-mode helpers")
    dev_sub = dev.add_subparsers(dest="dev_command", required=True)
    id_token = with_config(dev_sub.add_parser("id-token", help="print an ID token from the fake upstream"))
    id_token.add_argument("subject")
    id_token.add_argument("--claim", action="append", help="extra claim, name=value (JSON values allowed)")
    id_token.set_defaults(fn=cmd_dev)

    args = parser.parse_args(argv)
    from .config import ConfigError
    from ..keys.localfile import KeyFileError

    try:
        return args.fn(args)
    except (ConfigError, KeyFileError, RuntimeError, KeyError, ValueError) as exc:
        print(f"gatehouse-issuer: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
