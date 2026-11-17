"""What the example runners share: servers on background threads, a config
written from an example's template, the audit logs, and quiet SDK loggers.
Each ``run.py`` keeps only its own story."""

from __future__ import annotations

import json
import logging
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

import uvicorn
import yaml


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Background:
    """A uvicorn server on a thread, for the length of the demo."""

    def __init__(self, app: Any, port: int) -> None:
        config = uvicorn.Config(app, host="127.0.0.1", port=port, access_log=False, log_level="warning", lifespan="on")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> Background:
        self.thread.start()
        deadline = time.monotonic() + 10
        while not self.server.started:
            if time.monotonic() > deadline or not self.thread.is_alive():
                raise RuntimeError("a demo server didn't start")
            time.sleep(0.02)
        return self

    def __exit__(self, *exc: Any) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)


def write_config(template: Path, workdir: Path, issuer_port: int, mcp_port: int,
                 edit: Callable[[dict[str, Any]], None] | None = None) -> Path:
    """Copy an example's ``issuer.yaml`` into ``workdir`` with the real ports:
    the template's 127.0.0.1:8000 is the issuer, 127.0.0.1:8001 the order desk.
    ``edit`` may change the parsed config before it's written."""
    text = template.read_text()
    text = text.replace("127.0.0.1:8000", f"127.0.0.1:{issuer_port}").replace("127.0.0.1:8001", f"127.0.0.1:{mcp_port}")
    raw = yaml.safe_load(text)
    if edit is not None:
        edit(raw)
    path = workdir / "issuer.yaml"
    path.write_text(yaml.safe_dump(raw, sort_keys=False))
    return path


def make_workdir(path: str | None, prefix: str) -> Path:
    """The ``--workdir`` the user named, or a new temp dir."""
    workdir = Path(path) if path else Path(tempfile.mkdtemp(prefix=prefix))
    workdir.mkdir(parents=True, exist_ok=True)
    print(f"working in {workdir}", file=sys.stderr)
    return workdir


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def print_gatehouse_log(heading: str, lines: list[dict[str, Any]]) -> None:
    """mcp-gatehouse's audit log, one line per call: who, via which client, and why a refusal."""
    print(heading)
    for line in lines:
        caller = line.get("caller", {})
        reason = f"  {line['reason']}" if "reason" in line else ""
        print(f"  {line['tool']:<13} {line['outcome']:<7} for {caller.get('subject')!r} via {caller.get('client_id')!r}{reason}")


def quiet_sdk_loggers() -> None:
    """The SDK and its HTTP client log every request at INFO; the demo prints its own story."""
    logging.basicConfig(level=logging.WARNING)
    for name in ("mcp", "httpx2", "httpx"):
        logging.getLogger(name).setLevel(logging.ERROR)


def tool_result_text(result: Any) -> str:
    """An MCP tool result as text: its structured content as JSON, else its text parts."""
    if result.structured_content is not None:
        return json.dumps(result.structured_content)
    return " ".join(getattr(c, "text", "") for c in result.content)
