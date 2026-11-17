"""gatehouse-issuer: short-lived, narrowly scoped access tokens, validated offline.

This package is the validator and the permission matcher. The issuer server
is ``gatehouse_issuer.server`` (``pip install gatehouse-issuer[server]``),
and the mcp-gatehouse adapter is ``gatehouse_issuer.gatehouse``
(``pip install gatehouse-issuer[gatehouse]``).
"""

from .claims import ACCESS_TOKEN_TYP, AuthorizationDetail
from .introspection import Introspector
from .jwks import JWKSCache, StaticKeys
from .permsets import PermissionSetCache, StaticPermissionSets
from .revocations import RevocationList
from .permissions import (
    PERMS_VERSION,
    MalformedPermission,
    MalformedRequest,
    Pattern,
    PermissionSet,
    evaluate,
)
from .validator import ConfigurationError, InvalidToken, TokenValidator, VerifiedToken

__version__ = "0.1.0"

__all__ = [
    "ACCESS_TOKEN_TYP",
    "PERMS_VERSION",
    "AuthorizationDetail",
    "ConfigurationError",
    "Introspector",
    "InvalidToken",
    "JWKSCache",
    "MalformedPermission",
    "MalformedRequest",
    "Pattern",
    "PermissionSet",
    "PermissionSetCache",
    "RevocationList",
    "StaticKeys",
    "StaticPermissionSets",
    "TokenValidator",
    "VerifiedToken",
    "evaluate",
]
