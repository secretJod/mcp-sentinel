"""Core data types shared by the loader, rules and reporters."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any


class Severity(enum.IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.upper()]
        except KeyError as exc:
            names = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r}; expected one of: {names}") from exc


@dataclass(frozen=True)
class Tool:
    """One MCP tool as advertised by a server's ``tools/list`` response."""

    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    server: str = ""
    title: str = ""
    annotations: dict[str, Any] = field(default_factory=dict)
    output_schema: dict[str, Any] = field(default_factory=dict)

    @property
    def qualified_name(self) -> str:
        return f"{self.server}/{self.name}" if self.server else self.name

    def text_fields(self) -> list[tuple[str, str]]:
        """Every human/model-readable string in the tool, as (location, text) pairs.

        Locations look like ``description`` or ``inputSchema.properties.path.description``.
        Tool poisoning hides in any of these, not only the top-level description.
        """
        out: list[tuple[str, str]] = [("name", self.name)]
        if self.title:
            out.append(("title", self.title))
        if self.description:
            out.append(("description", self.description))
        _walk_schema(self.input_schema, "inputSchema", out)
        _walk_schema(self.output_schema, "outputSchema", out)
        title = self.annotations.get("title")
        if isinstance(title, str):
            out.append(("annotations.title", title))
        return out


# Real schemas are a few levels deep; the cap stops a hostile manifest from exhausting the stack
# while still scanning everything above that depth.
MAX_SCHEMA_DEPTH = 64


def _walk_schema(node: Any, path: str, out: list[tuple[str, str]], depth: int = 0) -> None:
    if depth > MAX_SCHEMA_DEPTH:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            child = f"{path}.{key}"
            if isinstance(value, str) and key in {
                "description",
                "title",
                "default",
                "examples",
                "pattern",
                "const",
            }:
                out.append((child, value))
            elif key in {"enum", "examples", "default"} and isinstance(value, list):
                for i, item in enumerate(value):
                    if isinstance(item, str):
                        out.append((f"{child}[{i}]", item))
            elif key == "properties" and isinstance(value, dict):
                for prop, sub in value.items():
                    out.append((f"{child}.{prop}", prop))
                    _walk_schema(sub, f"{child}.{prop}", out, depth + 1)
            else:
                _walk_schema(value, child, out, depth + 1)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            _walk_schema(item, f"{path}[{i}]", out, depth + 1)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    tool: str
    location: str
    evidence: str
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.name.lower(),
            "tool": self.tool,
            "location": self.location,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }
