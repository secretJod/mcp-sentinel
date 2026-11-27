"""Pin tool definitions and detect later changes ("rug pulls").

A server can advertise a harmless tool when you approve it, then quietly change the
description or schema later. ``pin`` stores a hash of each tool's definition. ``verify``
reports tools that were added, removed or changed since then.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from mcp_sentinel.models import Finding, Severity, Tool

LOCK_VERSION = 1


def tool_digest(tool: Tool) -> str:
    canonical = json.dumps(
        {
            "name": tool.name,
            "title": tool.title,
            "description": tool.description,
            "inputSchema": tool.input_schema,
            "outputSchema": tool.output_schema,
            "annotations": tool.annotations,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_lock(tools: list[Tool]) -> dict:
    return {
        "version": LOCK_VERSION,
        "tools": {t.qualified_name: tool_digest(t) for t in sorted(tools, key=lambda t: t.qualified_name)},
    }


def write_lock(tools: list[Tool], path: str | Path) -> None:
    Path(path).write_text(json.dumps(build_lock(tools), indent=2) + "\n", encoding="utf-8")


def read_lock(path: str | Path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if (
        not isinstance(data, dict)
        or data.get("version") != LOCK_VERSION
        or not isinstance(data.get("tools"), dict)
        or not all(isinstance(v, str) for v in data["tools"].values())
    ):
        raise ValueError(f"{path}: not an mcp-sentinel lockfile (version {LOCK_VERSION})")
    return data


def verify(tools: list[Tool], lock: dict) -> list[Finding]:
    pinned: dict[str, str] = lock["tools"]
    current = {t.qualified_name: tool_digest(t) for t in tools}
    findings: list[Finding] = []
    for name, digest in sorted(current.items()):
        if name not in pinned:
            findings.append(
                Finding(
                    "MCPS-LOCK-001",
                    "Tool added since pin",
                    Severity.MEDIUM,
                    name,
                    "lockfile",
                    "tool is not in the lockfile",
                    "Review the new tool, then run `mcp-sentinel pin`.",
                )
            )
        elif pinned[name] != digest:
            findings.append(
                Finding(
                    "MCPS-LOCK-002",
                    "Tool definition changed since pin (possible rug pull)",
                    Severity.HIGH,
                    name,
                    "lockfile",
                    f"pinned {pinned[name][:19]}…, now {digest[:19]}…",
                    "Diff the old and new definitions before trusting this server again.",
                )
            )
    for name in sorted(set(pinned) - set(current)):
        findings.append(
            Finding(
                "MCPS-LOCK-003",
                "Tool removed since pin",
                Severity.LOW,
                name,
                "lockfile",
                "tool is in the lockfile but no longer advertised",
                "Re-pin if the removal is expected.",
            )
        )
    return findings
