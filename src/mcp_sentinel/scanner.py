from __future__ import annotations

from mcp_sentinel.models import Finding, Severity, Tool
from mcp_sentinel.rules import SET_RULES, TOOL_RULES, load_builtin_rules


def scan_tools(
    tools: list[Tool],
    min_severity: Severity = Severity.INFO,
    disabled: frozenset[str] = frozenset(),
) -> list[Finding]:
    load_builtin_rules()
    findings: list[Finding] = []
    for rule_id, rule in TOOL_RULES.items():
        if rule_id in disabled:
            continue
        for tool in tools:
            findings.extend(rule(tool))
    for rule_id, rule in SET_RULES.items():
        if rule_id not in disabled:
            findings.extend(rule(tools))
    findings = [f for f in findings if f.severity >= min_severity]
    findings.sort(key=lambda f: (-f.severity, f.tool, f.rule_id, f.location))
    return findings
