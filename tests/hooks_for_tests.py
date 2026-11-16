"""An admission hook loaded by import path in test_config.py."""

from gatehouse_issuer.server import Admit, Reject


def agreement_v3(upstream_claims, member, stage):
    if upstream_claims.get("agreement_version", 0) >= 3:
        return Admit()
    return Reject("buyer agreement v3 not signed")
