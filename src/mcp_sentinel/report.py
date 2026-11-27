"""Render findings as text, JSON or SARIF 2.1.0 (for GitHub code scanning)."""

from __future__ import annotations

import json

from mcp_sentinel import __version__
from mcp_sentinel.models import Finding, Severity

_SARIF_LEVEL = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}


def render_text(findings: list[Finding], tool_count: int) -> str:
    if not findings:
        return f"Scanned {tool_count} tool(s): no findings.\n"
    lines = []
    for f in findings:
        lines.append(f"[{f.severity.name}] {f.rule_id} {f.title}")
        lines.append(f"    tool:     {f.tool}")
        lines.append(f"    where:    {f.location}")
        lines.append(f"    evidence: {f.evidence}")
        if f.remediation:
            lines.append(f"    fix:      {f.remediation}")
        lines.append("")
    counts = {s: sum(1 for f in findings if f.severity == s) for s in Severity}
    summary = ", ".join(f"{n} {s.name.lower()}" for s, n in sorted(counts.items(), reverse=True) if n)
    lines.append(f"Scanned {tool_count} tool(s): {len(findings)} finding(s) ({summary}).")
    return "\n".join(lines) + "\n"


def render_json(findings: list[Finding], tool_count: int) -> str:
    return json.dumps(
        {"version": __version__, "tools_scanned": tool_count, "findings": [f.to_dict() for f in findings]},
        indent=2,
        ensure_ascii=True,
    )


def render_sarif(findings: list[Finding], sources: dict[str, str] | str) -> str:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rules.setdefault(f.rule_id, {"id": f.rule_id, "shortDescription": {"text": f.title}})
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f"{f.tool} ({f.location}): {f.evidence}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": _source_for(f, sources)}}}],
                "properties": {"severity": f.severity.name.lower(), "tool": f.tool},
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-sentinel",
                        "version": __version__,
                        "informationUri": "https://github.com/secretJod/mcp-sentinel",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=True)


def _source_for(finding: Finding, sources: dict[str, str] | str) -> str:
    if isinstance(sources, str):
        return sources
    server = finding.tool.split("/", 1)[0] if "/" in finding.tool else ""
    return sources.get(server) or next(iter(sources.values()), "stdio")
