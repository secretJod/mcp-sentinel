"""Rule registry. Each rule module calls ``register`` at import time."""

from __future__ import annotations

from collections.abc import Callable, Iterable

from mcp_sentinel.models import Finding, Tool

# A per-tool rule inspects one tool; a cross-tool rule sees the whole set (needed for shadowing).
ToolRule = Callable[[Tool], Iterable[Finding]]
SetRule = Callable[[list[Tool]], Iterable[Finding]]

TOOL_RULES: dict[str, ToolRule] = {}
SET_RULES: dict[str, SetRule] = {}


def tool_rule(rule_id: str) -> Callable[[ToolRule], ToolRule]:
    def deco(fn: ToolRule) -> ToolRule:
        if rule_id in TOOL_RULES or rule_id in SET_RULES:
            raise ValueError(f"duplicate rule id {rule_id}")
        TOOL_RULES[rule_id] = fn
        return fn

    return deco


def set_rule(rule_id: str) -> Callable[[SetRule], SetRule]:
    def deco(fn: SetRule) -> SetRule:
        if rule_id in TOOL_RULES or rule_id in SET_RULES:
            raise ValueError(f"duplicate rule id {rule_id}")
        SET_RULES[rule_id] = fn
        return fn

    return deco


def load_builtin_rules() -> None:
    from mcp_sentinel.rules import structural, text  # noqa: F401
