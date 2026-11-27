"""Fetch ``tools/list`` from a stdio MCP server without any SDK dependency.

This starts the server process, so only use it on servers you would run anyway.
"""

from __future__ import annotations

import json
import queue
import shlex
import subprocess
import threading
import time
from typing import Any

from mcp_sentinel import __version__
from mcp_sentinel.loader import parse
from mcp_sentinel.models import Tool

PROTOCOL_VERSION = "2025-06-18"
MAX_PAGES = 100


def fetch_stdio(command: str, server: str = "", timeout: float = 30.0) -> list[Tool]:
    argv = shlex.split(command)
    proc = subprocess.Popen(
        argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
    )
    # Read stdout on a thread so a silent server can't hang us past the deadline.
    lines: queue.Queue[str | None] = queue.Queue()
    threading.Thread(target=_pump, args=(proc, lines), daemon=True).start()
    deadline = time.monotonic() + timeout
    try:
        _send(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 0,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-sentinel", "version": __version__},
                },
            },
        )
        _await(lines, 0, deadline)
        _send(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})

        raw_tools: list[Any] = []
        cursor = None
        for page in range(1, MAX_PAGES + 1):
            params = {"cursor": cursor} if cursor else {}
            _send(proc, {"jsonrpc": "2.0", "id": page, "method": "tools/list", "params": params})
            result = _await(lines, page, deadline) or {}
            raw_tools.extend(result.get("tools", []))
            cursor = result.get("nextCursor")
            if not cursor:
                break
        return parse({"tools": raw_tools}, server=server or argv[0])
    finally:
        proc.kill()
        proc.wait()


def _send(proc: subprocess.Popen, msg: dict) -> None:
    assert proc.stdin is not None
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()


def _pump(proc: subprocess.Popen, out: queue.Queue) -> None:
    assert proc.stdout is not None
    for line in proc.stdout:
        out.put(line)
    out.put(None)


def _await(lines: queue.Queue, want_id: int, deadline: float) -> Any:
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("timed out waiting for the MCP server")
        try:
            line = lines.get(timeout=remaining)
        except queue.Empty:
            continue
        if line is None:
            raise RuntimeError("server closed stdout before responding")
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue  # servers sometimes log to stdout; skip non-JSON lines
        if isinstance(msg, dict) and msg.get("id") == want_id:
            if "error" in msg:
                raise RuntimeError(f"server error: {msg['error']}")
            return msg.get("result")
