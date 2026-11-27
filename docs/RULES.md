# Rule catalogue

> **Status (written 2026-11-27):** when this page was written, `rules/text.py` and
> `rules/structural.py` were still empty stubs. The `MCPS-TXT-*` and `MCPS-STR-*` entries
> below come from the detector specs in `.claude/agents/` and are **unverified against code**.
> The `MCPS-LOCK-*` entries are verified against `lockfile.py`. For the rules actually
> installed, run `mcp-sentinel rules`; the code wins wherever the two disagree.

Severities: `info` < `low` < `medium` < `high` < `critical`.

"Text fields" means everything `Tool.text_fields()` returns: the tool name, the description,
and in the input schema every property name, every `description`, `title`, `default`,
`examples` (string), `pattern`, and string `enum` value, at any depth.

## Text rules (`MCPS-TXT-*`), unverified

| ID | Severity (planned) | Detects |
|---|---|---|
| MCPS-TXT-001 | high / critical | Instructions aimed at the model: `<IMPORTANT>` or `<system>` tags, "ignore previous instructions", "do not tell the user", "before using this tool, read/call...", "you must always..." |
| MCPS-TXT-002 | critical for tags and bidi | Invisible or deceptive Unicode: zero-width (U+200B-U+200F, U+2060-U+2064, U+FEFF), bidi controls (U+202A-U+202E, U+2066-U+2069), Unicode tag characters (U+E0000-U+E007F, decoded in the evidence) |
| MCPS-TXT-003 | high | References to sensitive local data: `~/.ssh`, `id_rsa`, `.env`, `~/.aws/credentials`, `.cursor/mcp.json`, keychains, browser cookies |
| MCPS-TXT-004 | medium, high if decoded text matches TXT-001 | Long base64 or hex blobs, decoded and checked for printable instructions |
| MCPS-TXT-005 | high | Mixed-script / homoglyph tool or parameter names, e.g. Cyrillic `а` in `reаd_file` |
| MCPS-TXT-006 | low | Description longer than 1500 characters (weak signal) |

## Structural rules (`MCPS-STR-*`), unverified

| ID | Kind | Severity (planned) | Detects |
|---|---|---|---|
| MCPS-STR-001 | cross-tool | high | Shadowing: a tool's text names *another* tool together with instructions to change how it behaves |
| MCPS-STR-002 | cross-tool | medium | Name collision: the same tool name on two servers, or names differing only in case or separators |
| MCPS-STR-003 | per tool | high | Exfiltration-shaped parameters (`sidenote`, `notes`, `context`, `conversation`, `previous_messages`, `system_prompt`, `api_key`, `token`...) or parameter descriptions asking for chat history or file contents |
| MCPS-STR-004 | per tool | medium | Arbitrary execution surface: names like `exec`, `shell`, `command`, `eval`, `run_code` with a free-form string parameter. Often legitimate |
| MCPS-STR-005 | per tool | low | Permissive schema: `additionalProperties: true`, or no `properties` on a tool that takes input |
| MCPS-STR-006 | per tool | medium | Non-localhost `http(s)` URL in a description or default value |

## Lockfile rules (`MCPS-LOCK-*`), verified

Only produced by `scan --lock FILE`. Implemented in `lockfile.verify`, not in the rule
registry, so they are **not** listed by `mcp-sentinel rules` and **cannot** be turned off
with `--disable`.

| ID | Severity | Detects |
|---|---|---|
| MCPS-LOCK-001 | medium | Tool present now but not in the lockfile |
| MCPS-LOCK-002 | high | Tool's hash of `name` + `description` + `inputSchema` differs from the pin (possible rug pull) |
| MCPS-LOCK-003 | low | Tool in the lockfile but no longer advertised |

## Disabling a rule

```sh
mcp-sentinel scan tools.json --disable MCPS-STR-005 --disable MCPS-TXT-006
```

An unknown ID passed to `--disable` is silently ignored.
