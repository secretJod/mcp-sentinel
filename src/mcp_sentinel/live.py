"""Fetch ``tools/list`` from a stdio MCP server without any SDK dependency.

This starts the server process, so only use it on servers you would run anyway.
"""

from __future__ import annotations

import json
import shlex
import subprocess
from typing import Any

from mcp_sentinel.loader import parse
from mcp_sentinel.models import Tool

PROTOCOL_VERSION = "2025-06-18"


def fetch_stdio(command: str, server: str = "", timeout: float = 30.0) -> list[Tool]:
    argv = shlex.split(command)
    proc = subprocess.Popen(
        argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
    )
    try:
        messages = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-sentinel", "version": "0.1.0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ]
        assert proc.stdin is not None and proc.stdout is not None
        for msg in messages:
            proc.stdin.write(json.dumps(msg) + "\n")
            proc.stdin.flush()
            if msg.get("id") == 1:
                _read_response(proc, 1)
        result = _read_response(proc, 2)
        return parse(result, server=server or argv[0])
    finally:
        proc.kill()
        proc.wait(timeout=timeout)


def _read_response(proc: subprocess.Popen, want_id: int) -> Any:
    assert proc.stdout is not None
    for line in proc.stdout:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue  # servers sometimes log to stdout; skip non-JSON lines
        if msg.get("id") == want_id:
            if "error" in msg:
                raise RuntimeError(f"server error: {msg['error']}")
            return msg.get("result")
    raise RuntimeError("server closed stdout before responding")
