"""OAuth error responses (RFC 6749 §5.2, RFC 8693 §2.2.2, RFC 9396 §5)."""

from __future__ import annotations

from typing import Any

__all__ = ["OAuthError"]


class OAuthError(Exception):
    """A refusal the token or revocation endpoint answers with.

    ``description`` goes to the client and is written for it: specific
    enough to fix the request, never a token or a secret. ``audit_reason``
    is what the audit log records when it should say more than the client
    is told (it defaults to the description).
    """

    def __init__(
        self,
        error: str,
        description: str,
        *,
        status: int = 400,
        audit_reason: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(f"{error}: {description}")
        self.error = error
        self.description = description
        self.status = status
        self.audit_reason = audit_reason or description
        self.headers = headers or {}
        self.audit_fields: dict[str, Any] = {}
        self.recorded = False

    def with_audit(self, *, recorded: bool = False, **fields: Any) -> OAuthError:
        """Attach what the audit line for this refusal should name, or mark
        it as already written (``recorded=True``)."""
        self.audit_fields.update(fields)
        self.recorded = recorded
        return self

    def body(self) -> dict[str, Any]:
        return {"error": self.error, "error_description": self.description}


def invalid_request(description: str) -> OAuthError:
    return OAuthError("invalid_request", description)


def invalid_client(description: str, audit_reason: str | None = None) -> OAuthError:
    # RFC 6749 §5.2: 401 when the client tried to authenticate.
    return OAuthError("invalid_client", description, status=401, audit_reason=audit_reason)


def invalid_grant(description: str, audit_reason: str | None = None) -> OAuthError:
    return OAuthError("invalid_grant", description, audit_reason=audit_reason)


def invalid_target(description: str) -> OAuthError:
    return OAuthError("invalid_target", description)


def invalid_scope(description: str) -> OAuthError:
    return OAuthError("invalid_scope", description)


def unauthorized_client(description: str) -> OAuthError:
    return OAuthError("unauthorized_client", description)


def access_denied(description: str, audit_reason: str | None = None) -> OAuthError:
    return OAuthError("access_denied", description, audit_reason=audit_reason)
