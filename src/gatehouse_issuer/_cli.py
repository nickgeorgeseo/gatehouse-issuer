"""The ``gatehouse-issuer`` command. It's the server's CLI, which needs the
``server`` extra; without it, this says what to install instead of a
traceback."""

from __future__ import annotations

import sys
from typing import Sequence

#: What the ``server`` extra installs, by the name it's imported as.
_SERVER_MODULES = frozenset({"starlette", "uvicorn", "yaml", "anyio"})


def main(argv: Sequence[str] | None = None) -> int:
    try:
        from .server.cli import main as cli_main
    except ModuleNotFoundError as exc:
        if (exc.name or "").split(".")[0] not in _SERVER_MODULES:
            raise
        sys.stderr.write(f"gatehouse-issuer: the command needs the server extra ({exc.name} isn't installed): "
                         "pip install 'gatehouse-issuer[server]'\n")
        return 1
    return cli_main(argv)
