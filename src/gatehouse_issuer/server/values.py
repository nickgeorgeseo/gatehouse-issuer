"""Checked readers for config values. Each refuses what it can't use with a
:class:`ConfigError` that says where in the config the problem is, so a
mistake stops the load instead of quietly widening or narrowing access."""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

__all__ = ["ID", "ConfigError", "identifier", "mapping", "only", "strings", "whole_number"]

#: A member, client or agent ID.
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}")


class ConfigError(ValueError):
    """The config can't be used as written."""


def mapping(value: Any, where: str) -> dict[str, Any]:
    """A mapping; a missing section is an empty one."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{where} must be a mapping")
    return value


def only(value: Mapping[str, Any], allowed: Iterable[str], where: str) -> None:
    """No key outside ``allowed``: a typo such as ``ceilng`` stops the load."""
    extra = set(value) - set(allowed)
    if extra:
        raise ConfigError(f"{where}: unknown key {sorted(extra)[0]!r}")


def identifier(value: Any, where: str) -> str:
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise ConfigError(f"{where}: {value!r} is not a valid ID (letters, digits and . _ : @ -, up to 128)")
    return value


def strings(value: Any, where: str) -> list[str]:
    """A list of non-empty strings; missing is empty."""
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ConfigError(f"{where} must be a list of strings")
    return list(value)


def whole_number(section: Mapping[str, Any], key: str, default: int, where: str) -> int:
    value = section.get(key, default)
    if type(value) is not int:
        raise ConfigError(f"{where}.{key} must be a whole number")
    return value
