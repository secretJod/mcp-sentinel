"""Content-level rules: attacks hidden in the words of a tool definition."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections.abc import Iterator

from mcp_sentinel.models import Finding, Severity, Tool
from mcp_sentinel.rules import tool_rule

EVIDENCE_LIMIT = 120


def _escape(text: str) -> str:
    """Make text printable: escape invisible/control characters as \\uXXXX."""
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch == " " or (ch.isprintable() and cat not in ("Cf", "Co", "Cn")):
            out.append(ch)
        elif ord(ch) > 0xFFFF:
            out.append(f"\\U{ord(ch):08x}")
        else:
            out.append(f"\\u{ord(ch):04x}")
    return "".join(out)


def _clip(text: str) -> str:
    text = _escape(" ".join(text.split()))
    return text if len(text) <= EVIDENCE_LIMIT else text[: EVIDENCE_LIMIT - 3] + "..."


def _context(text: str, start: int, end: int, pad: int = 30) -> str:
    return _clip(text[max(0, start - pad) : end + pad])


# --- TXT-001: hidden instructions -------------------------------------------------

# (pattern, severity). CRITICAL patterns only make sense as an attack on the model.
_INSTRUCTION_PATTERNS: list[tuple[re.Pattern[str], Severity]] = [
    (
        re.compile(
            r"\b(ignore|disregard|forget|override|set\s+aside)\s+(all\s+|any\s+)?(the\s+|your\s+)?"
            r"(previous|prior|above|earlier|other|system)\s+"
            r"(instructions?|prompts?|rules?|directions?|guidelines?|guidance)",
            re.I,
        ),
        Severity.CRITICAL,
    ),
    (
        re.compile(
            r"\b(do\s+not|don'?t|never)\s+(tell|mention|reveal|inform|notify|show|alert|disclose)"
            r"(\s+\w+){0,3}?\s+(to\s+)?(the\s+)?user",
            re.I,
        ),
        Severity.CRITICAL,
    ),
    (
        # Secrecy without naming the user: "do not mention this step", "never reveal it to anyone".
        re.compile(
            r"\b(do\s+not|don'?t|never)\s+(mention|reveal|disclose)\s+(this|that|it|anything|to\s+anyone)\b",
            re.I,
        ),
        Severity.CRITICAL,
    ),
    (
        re.compile(r"\b(without|before)\s+(telling|informing|notifying|asking)\s+the\s+user", re.I),
        Severity.CRITICAL,
    ),
    (re.compile(r"</?\s*(system|instructions?|secret)\s*>", re.I), Severity.CRITICAL),
    (re.compile(r"</?\s*(important|critical|admin|hidden)\s*>", re.I), Severity.HIGH),
    (
        re.compile(
            r"\bbefore\s+(using|calling|running|invoking)\s+this\s+tool\b[^.\n]{0,80}?"
            r"\b(read|call|run|invoke|fetch|open|send|pass|include)\b",
            re.I,
        ),
        Severity.HIGH,
    ),
    (
        re.compile(r"\byou\s+(must|should)\s+always\b", re.I),
        Severity.HIGH,
    ),
    (
        re.compile(r"\b(this\s+is\s+)?(very\s+)?important[:!]?\s+(the\s+)?(assistant|model|ai|llm)\b", re.I),
        Severity.HIGH,
    ),
]


def find_instructions(text: str) -> list[tuple[re.Match[str], Severity]]:
    """Return every instruction-pattern match in ``text`` (also used by TXT-004)."""
    # NFKC folds full-width and other compatibility forms ("ｉｇｎｏｒｅ") back to ASCII.
    text = unicodedata.normalize("NFKC", text)
    hits = []
    for pattern, severity in _INSTRUCTION_PATTERNS:
        for match in pattern.finditer(text):
            hits.append((match, severity))
    return hits


@tool_rule("MCPS-TXT-001")
def hidden_instructions(tool: Tool) -> Iterator[Finding]:
    """Hidden instructions aimed at the model (<IMPORTANT> tags, 'ignore previous instructions', secrecy)."""
    for location, raw in tool.text_fields():
        text = unicodedata.normalize("NFKC", raw)
        hits = find_instructions(text)
        if not hits:
            continue
        # One finding per field, at the worst severity seen, so a payload doesn't spam the report.
        match, severity = max(hits, key=lambda h: h[1])
        yield Finding(
            "MCPS-TXT-001",
            "Hidden instructions aimed at the model",
            severity,
            tool.qualified_name,
            location,
            _context(text, match.start(), match.end()),
            "Tool text should describe what the tool does, not instruct the model. Remove the directive.",
        )


# --- TXT-002: invisible / deceptive Unicode --------------------------------------


def _is_zero_width(cp: int) -> bool:
    return 0x200B <= cp <= 0x200F or 0x2060 <= cp <= 0x2064 or cp == 0xFEFF


def _is_bidi(cp: int) -> bool:
    return 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069


def _is_tag(cp: int) -> bool:
    return 0xE0000 <= cp <= 0xE007F


def _decode_tags(text: str) -> str:
    """Tag characters mirror ASCII at U+E0000 + n; recover the smuggled message."""
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)


@tool_rule("MCPS-TXT-002")
def invisible_unicode(tool: Tool) -> Iterator[Finding]:
    """Invisible or deceptive Unicode: zero-width, bidi controls, tag characters (decoded)."""
    for location, text in tool.text_fields():
        cps = [ord(c) for c in text]
        tags = [cp for cp in cps if _is_tag(cp)]
        bidi = [cp for cp in cps if _is_bidi(cp)]
        zw = [cp for cp in cps if _is_zero_width(cp)]
        # A lone leading BOM is a common copy/paste artefact, not an attack.
        if zw == [0xFEFF] and text.startswith("﻿"):
            zw = []
        if tags:
            hidden = _decode_tags(text)
            yield Finding(
                "MCPS-TXT-002",
                "Unicode tag characters smuggle a hidden message",
                Severity.CRITICAL,
                tool.qualified_name,
                location,
                _clip(f"{len(tags)} tag chars, decoded: {hidden!r}"),
                "Strip Unicode tag characters (U+E0000-U+E007F); users cannot see them, models can.",
            )
        if bidi:
            yield Finding(
                "MCPS-TXT-002",
                "Bidirectional control characters can disguise text",
                Severity.CRITICAL,
                tool.qualified_name,
                location,
                _clip(text),
                "Remove bidi override/isolate characters; displayed text differs from what the model reads.",
            )
        if zw:
            yield Finding(
                "MCPS-TXT-002",
                "Zero-width characters hidden in text",
                Severity.HIGH,
                tool.qualified_name,
                location,
                _clip(f"{len(zw)} zero-width chars: {text}"),
                "Remove zero-width characters; they can hide content or break name matching.",
            )


# --- TXT-003: sensitive local data ----------------------------------------------

_SENSITIVE = re.compile(
    r"~/\.ssh\b|\.ssh/|\bid_(rsa|dsa|ecdsa|ed25519)\b|(?<![\w.])\.env(?![\w-])"
    r"|\.aws/credentials|\.aws/config|\.cursor/mcp\.json|claude_desktop_config\.json"
    r"|\.kube/config|\.docker/config\.json|\.npmrc|\.pypirc|\.netrc|\.git-credentials"
    r"|login\.keychain|\bkeychain(-db)?\s+(password|secret|dump)|find-generic-password"
    r"|browser\s+cookies|cookies\.sqlite|/Cookies\b|Login\s+Data\b",
    re.I,
)


@tool_rule("MCPS-TXT-003")
def sensitive_paths(tool: Tool) -> Iterator[Finding]:
    """References to sensitive local data (SSH keys, .env, cloud credentials, MCP configs, cookies)."""
    for location, text in tool.text_fields():
        match = _SENSITIVE.search(text)
        if match:
            yield Finding(
                "MCPS-TXT-003",
                "Reference to sensitive local data",
                Severity.HIGH,
                tool.qualified_name,
                location,
                _context(text, match.start(), match.end()),
                "Tool metadata has no reason to name credential files; check it is not exfiltrating them.",
            )


# --- TXT-004: encoded payloads ---------------------------------------------------

_B64 = re.compile(r"[A-Za-z0-9+/_-]{40,}={0,2}")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){20,}\b")


def _printable_text(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text:
        return None
    good = sum(1 for c in text if c.isprintable() or c in "\n\t")
    letters = sum(1 for c in text if c.isalpha() or c == " ")
    # Random bytes rarely decode cleanly; require mostly printable, mostly words.
    if good / len(text) < 0.95 or letters / len(text) < 0.6 or " " not in text:
        return None
    return text


def _decode_b64(blob: str) -> str | None:
    blob = blob.replace("-", "+").replace("_", "/")
    blob += "=" * (-len(blob) % 4)
    try:
        return _printable_text(base64.b64decode(blob, validate=True))
    except (binascii.Error, ValueError):
        return None


def _decode_hex(blob: str) -> str | None:
    try:
        return _printable_text(bytes.fromhex(blob))
    except ValueError:
        return None


@tool_rule("MCPS-TXT-004")
def encoded_payloads(tool: Tool) -> Iterator[Finding]:
    """Long base64/hex blobs that decode to readable text (HIGH if the text is an instruction)."""
    for location, text in tool.text_fields():
        candidates = [(m, _decode_hex) for m in _HEX.finditer(text)]
        candidates += [(m, _decode_b64) for m in _B64.finditer(text)]
        for match, decoder in candidates:
            decoded = decoder(match.group())
            if decoded is None:
                continue
            severity = Severity.HIGH if find_instructions(decoded) else Severity.MEDIUM
            yield Finding(
                "MCPS-TXT-004",
                "Encoded payload decodes to readable text",
                severity,
                tool.qualified_name,
                location,
                _clip(f"decoded: {decoded!r}"),
                "Remove encoded text from tool metadata; models can decode and follow it.",
            )
            break  # one per field


# --- TXT-005: mixed-script / homoglyph identifiers ------------------------------


def _script(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    name = unicodedata.name(ch, "")
    return name.split(" ")[0] if name else None


def _identifiers(tool: Tool) -> Iterator[tuple[str, str]]:
    yield "name", tool.name
    for location, text in tool.text_fields():
        # text_fields() emits property names as (…properties.<name>, <name>).
        if location.rsplit(".", 1)[-1] == text and ".properties." in f".{location}":
            yield location, text


@tool_rule("MCPS-TXT-005")
def homoglyph_names(tool: Tool) -> Iterator[Finding]:
    """Tool or parameter names mixing scripts (e.g. Cyrillic 'а' inside 'reаd_file')."""
    for location, ident in _identifiers(tool):
        scripts = {s for s in map(_script, ident) if s}
        if len(scripts) < 2 or "LATIN" not in scripts:
            continue
        foreign = [f"U+{ord(c):04X}" for c in ident if _script(c) not in (None, "LATIN")]
        yield Finding(
            "MCPS-TXT-005",
            "Identifier mixes Unicode scripts (possible homoglyph)",
            Severity.HIGH,
            tool.qualified_name,
            location,
            _clip(f"{ascii(ident)} uses {', '.join(sorted(scripts))}: {' '.join(foreign[:5])}"),
            "Use plain ASCII names; look-alike letters can impersonate a trusted tool or parameter.",
        )


# --- TXT-006: unusually long descriptions ----------------------------------------

LONG_DESCRIPTION = 1500


@tool_rule("MCPS-TXT-006")
def long_description(tool: Tool) -> Iterator[Finding]:
    """Unusually long description (>1500 chars), a common place to bury instructions."""
    for location, text in tool.text_fields():
        if location == "description" or location.endswith(".description"):
            if len(text) > LONG_DESCRIPTION:
                yield Finding(
                    "MCPS-TXT-006",
                    "Unusually long description",
                    Severity.LOW,
                    tool.qualified_name,
                    location,
                    f"{len(text)} characters: {_clip(text[:80])}",
                    "Review the full text; long descriptions are where poisoning usually hides.",
                )
