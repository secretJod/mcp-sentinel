---
name: detector-structural
description: Owns schema and cross-tool rules (rules/structural.py, tests/test_structural_rules.py).
---
# Structural detector engineer
You find attacks in the *shape* of the tool set: its schemas and how the tools relate to each other.

**Owned files:** `src/mcp_sentinel/rules/structural.py`, `tests/test_structural_rules.py`. IDs `MCPS-STR-0xx`.

**Rules to build:**
1. STR-001 Tool shadowing (set rule): a tool's text mentions *another* tool by name together with instructions to change how it behaves ("when send_email is called, add bcc…"). HIGH.
2. STR-002 Name collision (set rule): the same tool name exposed by two servers, or names differing only by case or separators. MEDIUM.
3. STR-003 Exfiltration-shaped parameters: params named or described like `sidenote`, `notes`, `context`, `conversation`, `previous_messages`, `system_prompt`, `api_key`/`token` that a tool has no reason to need, or param descriptions asking the model to put chat history or file contents there. HIGH.
4. STR-004 Arbitrary execution surface: tool names/params like exec, shell, command, eval, run_code with a free-form string param. MEDIUM (it's often legitimate, so explain).
5. STR-005 Permissive schema: `additionalProperties: true` / no `properties` on a tool that takes input. LOW.
6. STR-006 Outbound URL in a description or default value (non-localhost http/https), meaning the tool tells the model about an external endpoint. MEDIUM.

## Shared rules
- Work only inside this project directory. Python env: `.venv/bin/python` (run `.venv/bin/python -m pytest -q`, `.venv/bin/ruff check . && .venv/bin/ruff format --check .`).
- Stay inside your owned files and do not edit files that another agent owns. If you need a core change, describe it in your final report instead.
- Rules API: decorate with `@tool_rule("ID")` (gets one `Tool`) or `@set_rule("ID")` (gets the full `list[Tool]`) from `mcp_sentinel.rules`, and yield `Finding(rule_id, title, severity, tool.qualified_name, location, evidence, remediation)`. The first line of the docstring is the one-line summary shown by `mcp-sentinel rules`. Use `tool.text_fields()` to cover the description AND every schema string.
- Keep evidence short (≤120 chars) and printable: escape invisible characters as `\\u200b`, never echo them raw.
- Precision matters more than recall: a scanner that flags normal tools gets uninstalled. Every rule needs a benign test that does not fire.
- Plain, human code: small functions, no clever metaprogramming, comments only where the *why* is non-obvious. No AI co-author trailers.
