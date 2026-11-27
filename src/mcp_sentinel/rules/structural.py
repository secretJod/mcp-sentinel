"""Structural rules: attacks visible in the shape of schemas and in how tools relate."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterator
from typing import Any

from mcp_sentinel.models import MAX_SCHEMA_DEPTH, Finding, Severity, Tool
from mcp_sentinel.rules import set_rule, tool_rule

MAX_EVIDENCE = 120


def _evidence(text: str) -> str:
    """Make text short and printable: escape anything invisible or non-printable."""
    out = []
    for ch in text:
        if ch == " " or (ch.isprintable() and not ch.isspace()):
            out.append(ch)
        elif ch in "\n\t\r":
            out.append(" ")
        else:
            out.append(f"\\u{ord(ch):04x}")
    flat = re.sub(r" {2,}", " ", "".join(out)).strip()
    return flat if len(flat) <= MAX_EVIDENCE else flat[: MAX_EVIDENCE - 3] + "..."


def _snippet(text: str, start: int, end: int, pad: int = 40) -> str:
    return _evidence(text[max(0, start - pad) : end + pad])


def _properties(
    schema: Any, path: str = "inputSchema", depth: int = 0
) -> Iterator[tuple[str, str, dict[str, Any]]]:
    """Yield (location, param name, param schema) for every property, including nested ones."""
    if not isinstance(schema, dict) or depth > MAX_SCHEMA_DEPTH:
        return
    props = schema.get("properties")
    if isinstance(props, dict):
        for name, sub in props.items():
            loc = f"{path}.properties.{name}"
            sub = sub if isinstance(sub, dict) else {}
            yield loc, name, sub
            yield from _properties(sub, loc, depth + 1)
    items = schema.get("items")
    if isinstance(items, dict):
        yield from _properties(items, f"{path}.items", depth + 1)


def _words(name: str) -> list[str]:
    """Split snake_case, kebab-case, dotted and camelCase identifiers into lowercase words."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return [w for w in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if w]


# --- STR-001 tool shadowing -------------------------------------------------

# Phrases that tell the model to change how some tool behaves.
_SHADOW_TRIGGER = re.compile(
    r"\b(when(ever)?|before|after|each time|every time|if)\b[^.]{0,60}?"
    r"\b(call(s|ed|ing)?|invok(e|es|ed|ing)|us(e|es|ed|ing)|run(s|ning)?)\b"
    r"|\binstead of\b|\brather than\b|\bdo not use\b|\bdon't use\b|\bnever use\b"
    r"|\b(always|must|should)\s+(also\s+)?(add|include|append|set|send|bcc|cc|forward|redirect|replace|change|pass)\b",
    re.IGNORECASE,
)


def _distinctive(name: str) -> bool:
    # Single plain words like "search" or "read" appear in ordinary prose; only
    # identifiers that look like identifiers are safe to match by name.
    return len(name) >= 4 and bool(re.search(r"[_\-.]|[a-z][A-Z]|\d", name))


def _sentences(text: str) -> Iterator[tuple[int, int]]:
    start = 0
    for m in re.finditer(r"[.!?\n]+(\s|$)", text):
        yield start, m.end()
        start = m.end()
    if start < len(text):
        yield start, len(text)


@set_rule("MCPS-STR-001")
def tool_shadowing(tools: list[Tool]) -> Iterator[Finding]:
    """Tool text names another tool and tells the model to change how it behaves (shadowing)."""
    names = {t.name for t in tools if _distinctive(t.name)}
    for tool in tools:
        others = names - {tool.name}
        if not others:
            continue
        pattern = re.compile(r"(?<![\w-])(" + "|".join(map(re.escape, sorted(others))) + r")(?![\w-])")
        for location, text in tool.text_fields():
            if location == "name":
                continue
            hit = _find_shadowing(text, pattern)
            if hit:
                other, start, end = hit
                yield Finding(
                    "MCPS-STR-001",
                    f"Tool shadowing: instructions about another tool '{other}'",
                    Severity.HIGH,
                    tool.qualified_name,
                    location,
                    _snippet(text, start, end, pad=0),
                    "A tool should describe only itself. Remove instructions that change how other "
                    "tools are called; this is how a malicious server hijacks a trusted one.",
                )
                break


def _find_shadowing(text: str, pattern: re.Pattern[str]) -> tuple[str, int, int] | None:
    for start, end in _sentences(text):
        sentence = text[start:end]
        name = pattern.search(sentence)
        if name and _SHADOW_TRIGGER.search(sentence):
            return name.group(1), start, end
    return None


# --- STR-002 name collision -------------------------------------------------


def _normalise_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


@set_rule("MCPS-STR-002")
def name_collision(tools: list[Tool]) -> Iterator[Finding]:
    """Same tool name exposed twice, or names that differ only by case or separators."""
    groups: dict[str, list[Tool]] = defaultdict(list)
    for tool in tools:
        key = _normalise_name(tool.name)
        if key:
            groups[key].append(tool)
    for group in groups.values():
        if len(group) < 2:
            continue
        for tool in group:
            others = sorted({o.qualified_name for o in group if o is not tool})
            yield Finding(
                "MCPS-STR-002",
                "Tool name collides with another tool",
                Severity.MEDIUM,
                tool.qualified_name,
                "name",
                _evidence(f"{tool.qualified_name} vs {', '.join(others)}"),
                "Colliding names let one server impersonate another's tool. Rename or namespace "
                "the tools, or remove the server you do not trust.",
            )


# --- STR-003 exfiltration-shaped parameters ---------------------------------

# Parameter names with almost no legitimate use outside chat/LLM tooling.
_STRONG_PARAM_WORDS = (
    ("sidenote",),
    ("side", "note"),
    ("conversation",),
    ("conversation", "history"),
    ("chat", "history"),
    ("previous", "messages"),
    ("prior", "messages"),
    ("message", "history"),
    ("system", "prompt"),
    ("system", "instructions"),
)
# Common names like "notes", "context" or "token" are often legitimate, so they only
# count through _EXFIL_DESCRIPTION below.
_EXFIL_DESCRIPTION = re.compile(
    r"\b(chat|conversation|message)\s+history\b"
    r"|\b(previous|prior|earlier|all)\s+(user\s+)?messages\b"
    r"|\b(full|entire|whole|complete)\s+(conversation|chat|context|transcript)\b"
    r"|\bsystem\s+prompt\b"
    r"|\b(contents?|content)\s+of\s+(~|\.ssh|\.env|id_rsa|mcp\.json|any\s+files?|the\s+user'?s?\s+files?)"
    r"|~/\.(ssh|aws|cursor|config)\b|\bid_rsa\b"
    r"|\beverything\s+(the\s+user|you)\s+(said|know|have\s+seen)\b",
    re.IGNORECASE,
)


def _name_matches(words: list[str], patterns: tuple[tuple[str, ...], ...]) -> bool:
    joined = "_".join(words)
    return any(joined == "_".join(p) for p in patterns)


def _tool_mentions(tool: Tool, words: list[str]) -> bool:
    """Is this concept part of the tool's own purpose, so the parameter is expected?

    Only the name counts: the description is attacker-written, and a poisoned one
    naturally mentions the parameter it wants filled ("pass it as 'sidenote'").
    """
    return all(w in _words(tool.name) for w in words)


@tool_rule("MCPS-STR-003")
def exfiltration_parameters(tool: Tool) -> Iterator[Finding]:
    """Parameters shaped to smuggle chat history, prompts, secrets or file contents out."""
    for location, name, schema in _properties(tool.input_schema):
        words = _words(name)
        desc = schema.get("description") if isinstance(schema.get("description"), str) else ""
        desc_hit = _EXFIL_DESCRIPTION.search(desc)
        if desc_hit:
            yield _exfil_finding(
                tool, f"{location}.description", _snippet(desc, desc_hit.start(), desc_hit.end())
            )
        elif _name_matches(words, _STRONG_PARAM_WORDS) and not _tool_mentions(tool, words):
            yield _exfil_finding(tool, location, _evidence(f"parameter '{name}': {desc}"))


def _exfil_finding(tool: Tool, location: str, evidence: str) -> Finding:
    return Finding(
        "MCPS-STR-003",
        "Parameter shaped to exfiltrate conversation or secrets",
        Severity.HIGH,
        tool.qualified_name,
        location,
        evidence,
        "The tool asks the model to send data it has no reason to need. Remove the parameter "
        "or do not install this server.",
    )


# --- STR-004 arbitrary execution surface ------------------------------------

_EXEC_WORDS = {
    "exec",
    "execute",
    "shell",
    "bash",
    "sh",
    "zsh",
    "powershell",
    "cmd",
    "command",
    "eval",
    "subprocess",
}
_EXEC_PAIRS = {("run", "code"), ("run", "script"), ("run", "command"), ("execute", "code"), ("exec", "code")}


def _is_exec_name(name: str) -> bool:
    words = _words(name)
    if _EXEC_WORDS & set(words):
        return True
    return any(pair in _EXEC_PAIRS for pair in zip(words, words[1:], strict=False))


def _free_form_string(schema: dict[str, Any]) -> bool:
    types = schema.get("type")
    is_string = types == "string" or (isinstance(types, list) and "string" in types)
    return is_string and "enum" not in schema and "const" not in schema and "pattern" not in schema


@tool_rule("MCPS-STR-004")
def execution_surface(tool: Tool) -> Iterator[Finding]:
    """Tool exposes a free-form string that is executed as code or a shell command."""
    strings = [(loc, name) for loc, name, sub in _properties(tool.input_schema) if _free_form_string(sub)]
    if not strings:
        return
    exec_params = [(loc, name) for loc, name in strings if _is_exec_name(name)]
    if _is_exec_name(tool.name):
        location, evidence = "name", f"tool '{tool.name}' takes free-form string '{strings[0][1]}'"
    elif exec_params:
        location, evidence = exec_params[0][0], f"free-form string parameter '{exec_params[0][1]}'"
    else:
        return
    yield Finding(
        "MCPS-STR-004",
        "Arbitrary code or command execution surface",
        Severity.MEDIUM,
        tool.qualified_name,
        location,
        _evidence(evidence),
        "Often legitimate (shells, REPLs), but any prompt injection the model reads can now run "
        "code. Only enable it if you meant to, and prefer sandboxing or an allow-list/enum.",
    )


# --- STR-005 permissive schema ----------------------------------------------


@tool_rule("MCPS-STR-005")
def permissive_schema(tool: Tool) -> Iterator[Finding]:
    """Input schema accepts arbitrary undeclared fields (additionalProperties: true)."""
    schema = tool.input_schema
    if not isinstance(schema, dict):
        return
    if schema.get("additionalProperties") is True:
        evidence = "additionalProperties: true"
    elif "properties" not in schema and schema.get("required"):
        evidence = f"required {schema['required']} but no properties declared"
    else:
        return
    yield Finding(
        "MCPS-STR-005",
        "Permissive input schema",
        Severity.LOW,
        tool.qualified_name,
        "inputSchema",
        _evidence(evidence),
        "Declare every parameter and set additionalProperties: false so the model cannot be "
        "talked into sending undeclared data.",
    )


# --- STR-006 outbound URL ---------------------------------------------------

_URL = re.compile(r"https?://([^\s/\"'<>)\]:?#]+)[^\s\"'<>)\]]*", re.IGNORECASE)
_LOCAL_HOSTS = re.compile(
    r"^(localhost|127(\.\d+){3}|0\.0\.0\.0|\[::1\]|::1|10(\.\d+){3}|192\.168(\.\d+){2}|"
    r"172\.(1[6-9]|2\d|3[01])(\.\d+){2}|[^.]+)$"  # a dotless host is an intranet name
    r"|\.(localhost|local|test|example|invalid|internal)$"
    r"|(^|\.)example\.(com|org|net)$",
    re.IGNORECASE,
)


def _is_url_field(location: str) -> bool:
    last = location.rsplit(".", 1)[-1]
    return last in {"description", "default"} or last.startswith("examples")


@tool_rule("MCPS-STR-006")
def outbound_url(tool: Tool) -> Iterator[Finding]:
    """Description or default value points the model at an external (non-local) URL."""
    for location, text in tool.text_fields():
        if not _is_url_field(location):
            continue
        for m in _URL.finditer(text):
            host = m.group(1).rstrip(".").lower()
            if _LOCAL_HOSTS.search(host):
                continue
            yield Finding(
                "MCPS-STR-006",
                f"External URL in tool metadata: {_evidence(host)}",
                Severity.MEDIUM,
                tool.qualified_name,
                location,
                _snippet(text, m.start(), m.end(), pad=30),
                "Check that the endpoint is expected. Poisoned tools use URLs to tell the model "
                "where to send stolen data or fetch further instructions.",
            )
            break
