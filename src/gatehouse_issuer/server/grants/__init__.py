"""``/token`` grants. Each is a :class:`GrantHandler` registered on the
:class:`~..issuer.Issuer` by its ``grant_type``: the three here always, and
``authorization_code`` when ``/authorize`` is on. A grant of your own is
one more handler (``Issuer(grants=[...])``)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Mapping, Protocol, runtime_checkable

from ..errors import invalid_request

if TYPE_CHECKING:
    from ..issuer import Issuer

__all__ = [
    "ACCESS_TOKEN_TYPE",
    "GrantHandler",
    "ID_TOKEN_TYPE",
    "JWT_TOKEN_TYPE",
    "TOKEN_EXCHANGE",
    "TokenRequest",
    "default_grants",
]

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ID_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id_token"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt"


@dataclass(frozen=True)
class TokenRequest:
    """A parsed form body. Every parameter appears once, except ``resource``
    (RFC 8707 lets it repeat; this issuer then refuses more than one)."""

    params: Mapping[str, str]
    resources: tuple[str, ...] = ()
    max_token_bytes: int | None = None
    """A smaller budget than ``tokens.max_bytes`` for this request's token:
    cookie mode's, which must fit a 4 KB cookie. Never from the form."""

    def get(self, name: str) -> str | None:
        value = self.params.get(name)
        return value if value else None

    def require(self, name: str) -> str:
        value = self.get(name)
        if value is None:
            raise invalid_request(f"{name} is required")
        return value


@runtime_checkable
class GrantHandler(Protocol):
    grant_type: str

    async def handle(self, request: TokenRequest, issuer: Issuer) -> dict[str, Any]: ...


def default_grants() -> list[GrantHandler]:
    from .client_credentials import ClientCredentialsGrant
    from .exchange import TokenExchangeGrant
    from .refresh import RefreshTokenGrant

    return [TokenExchangeGrant(), RefreshTokenGrant(), ClientCredentialsGrant()]
