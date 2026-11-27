"""Load MCP tool definitions from the JSON shapes people actually have on disk.

Accepted shapes:
  * a JSON-RPC response: ``{"jsonrpc": "2.0", "result": {"tools": [...]}}``
  * a ``tools/list`` result: ``{"tools": [...]}``
  * a bare list of tools: ``[...]``
  * a multi-server snapshot: ``{"servers": {"name": {"tools": [...]}}}``
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcp_sentinel.models import Tool


class ManifestError(ValueError):
    pass


def load_file(path: str | Path, server: str = "") -> list[Tool]:
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ManifestError(f"{p}: invalid JSON ({exc})") from exc
    return parse(data, server=server or p.stem)


def parse(data: Any, server: str = "") -> list[Tool]:
    if isinstance(data, dict) and isinstance(data.get("servers"), dict):
        tools: list[Tool] = []
        for name, sub in data["servers"].items():
            tools.extend(parse(sub, server=name))
        return tools
    if isinstance(data, dict) and isinstance(data.get("result"), dict):
        data = data["result"]
    if isinstance(data, dict) and "tools" in data:
        data = data["tools"]
    if not isinstance(data, list):
        raise ManifestError("expected a tools/list result, a list of tools, or a {'servers': ...} snapshot")
    return [_tool(item, server, i) for i, item in enumerate(data)]


def _tool(item: Any, server: str, index: int) -> Tool:
    if not isinstance(item, dict) or not isinstance(item.get("name"), str):
        raise ManifestError(f"tool #{index} has no string 'name'")
    schema = item.get("inputSchema", item.get("input_schema", {}))
    output = item.get("outputSchema", {})
    annotations = item.get("annotations", {})
    return Tool(
        name=item["name"],
        description=item.get("description") or "",
        input_schema=schema if isinstance(schema, dict) else {},
        server=server,
        title=item.get("title") if isinstance(item.get("title"), str) else "",
        annotations=annotations if isinstance(annotations, dict) else {},
        output_schema=output if isinstance(output, dict) else {},
    )
