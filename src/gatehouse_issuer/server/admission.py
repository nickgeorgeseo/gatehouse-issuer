"""Admission hooks: deployer rules that run in the issuer at login and at
every refresh (design G7, decision B5).

A hook is any callable, sync or async::

    def agreement_v3(upstream_claims, member, stage):
        if upstream_claims.get("agreement_version", 0) < 3:
            return Reject("buyer agreement v3 not signed")
        return Admit()

- ``upstream_claims``: at login, the upstream ID token's claims named in
  ``upstream.session_claims`` plus its ``iss`` and ``sub``. At refresh
  there's no new upstream token, so it's the same claims, as stored with
  the session at login.
- ``member``: the :class:`~gatehouse_issuer.server.membership.Member`,
  re-read from the directory on every call.
- ``stage``: ``"login"`` or ``"refresh"``.

Only :class:`Admit` admits. A hook that returns anything else, raises, or
takes longer than ``timeout`` rejects. Hooks run in order, and the first
rejection wins. A rejection at refresh revokes the session, so the user
has to sign in again, with a fresh upstream token.
"""

from __future__ import annotations

import inspect
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Literal, Mapping, Sequence, Union

import anyio

from .membership import Member

__all__ = ["Admit", "Hook", "Reject", "Stage", "run_hooks"]

Stage = Literal["login", "refresh"]


@dataclass(frozen=True)
class Admit:
    """The hook admits the user."""


@dataclass(frozen=True)
class Reject:
    """The hook refuses, and says why. The reason goes to the audit log and
    to the client."""

    reason: str

    def __post_init__(self) -> None:
        if not isinstance(self.reason, str) or not self.reason.strip():
            raise TypeError("Reject(reason) needs a non-empty reason")


Outcome = Union[Admit, Reject]
Hook = Callable[[Mapping[str, Any], Member, Stage], Union[Outcome, Awaitable[Outcome]]]


def _name(hook: Any) -> str:
    return getattr(hook, "__qualname__", None) or type(hook).__name__


async def run_hooks(
    hooks: Sequence[Hook], upstream_claims: Mapping[str, Any], member: Member, stage: Stage, *, timeout: float = 5.0
) -> Outcome:
    for hook in hooks:
        name = _name(hook)
        try:
            with anyio.fail_after(timeout):
                if inspect.iscoroutinefunction(hook) or inspect.iscoroutinefunction(getattr(hook, "__call__", None)):
                    outcome = await hook(upstream_claims, member, stage)
                else:
                    # abandon_on_cancel: a hung sync hook can't hold the request past the deadline.
                    outcome = await anyio.to_thread.run_sync(
                        hook, upstream_claims, member, stage, abandon_on_cancel=True
                    )
                    if inspect.isawaitable(outcome):
                        outcome = await outcome
        except TimeoutError:
            return Reject(f"admission hook {name} timed out")
        except Exception as exc:  # noqa: BLE001 - a failing hook rejects; it never admits
            return Reject(f"admission hook {name} failed ({type(exc).__name__})")
        if isinstance(outcome, Reject):
            return outcome
        if not isinstance(outcome, Admit):
            return Reject(f"admission hook {name} returned {type(outcome).__name__}, not Admit or Reject")
    return Admit()
