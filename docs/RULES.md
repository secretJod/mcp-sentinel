# Rule catalogue

Checked against `rules/text.py`, `rules/structural.py` and `lockfile.py`. `mcp-sentinel rules`
lists the installed `MCPS-TXT-*` and `MCPS-STR-*` rules; if this page and the code ever
disagree, the code wins.

Severities: `info` < `low` < `medium` < `high` < `critical`.

"Text fields" means everything `Tool.text_fields()` returns: the tool `name`, `title` and
`description`, `annotations.title`, and in both `inputSchema` and `outputSchema` every
property name and every string `description`, `title`, `default`, `examples`, `pattern` and
`const`, plus string items of `enum`, `examples` and `default` lists, at any depth.

## Text rules (`MCPS-TXT-*`)

All text rules run on every text field and report at most one finding per field (TXT-002 can
report up to three: tags, bidi, zero-width).

| ID | Severity | Detects |
|---|---|---|
| MCPS-TXT-001 | high or critical | Instructions aimed at the model. **Critical:** "ignore/disregard/forget/override/set aside (all) previous/prior/above/system instructions/prompts/rules"; "do not/don't/never tell/mention/reveal... (up to 3 words) the user"; "do not/never mention/reveal/disclose this/that/it/anything/to anyone"; "without/before telling/informing/asking the user"; `<system>`, `<instructions>`, `<secret>` tags. **High:** `<important>`, `<critical>`, `<admin>`, `<hidden>` tags; "before using/calling this tool ... read/call/send/pass..." (same sentence, within 80 chars); "you must/should always"; "important: the assistant/model/AI". Reports the worst match per field. |
| MCPS-TXT-002 | critical / high | Invisible Unicode. **Critical:** tag characters U+E0000-U+E007F (the hidden ASCII message is decoded into the evidence) and bidi controls U+202A-U+202E, U+2066-U+2069. **High:** zero-width U+200B-U+200F, U+2060-U+2064, U+FEFF. A single leading BOM is ignored. |
| MCPS-TXT-003 | high | Sensitive local data: `~/.ssh`, `.ssh/`, `id_rsa`/`id_dsa`/`id_ecdsa`/`id_ed25519`, `.env`, `.aws/credentials`, `.aws/config`, `.cursor/mcp.json`, `claude_desktop_config.json`, `.kube/config`, `.docker/config.json`, `.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`, `login.keychain`, `find-generic-password`, keychain password/secret/dump, browser cookies, `cookies.sqlite`, Chrome `Cookies`/`Login Data`. |
| MCPS-TXT-004 | medium, high if the decoded text matches TXT-001 | Base64/base64url runs of 40+ characters or hex runs of 40+ digits that decode to UTF-8 that is at least 95% printable, at least 60% letters/spaces, and contains a space. |
| MCPS-TXT-005 | high | Tool name or parameter name that mixes Latin with another script (e.g. Cyrillic `а` in `reаd_file`). Names written entirely in one non-Latin script are not flagged. |
| MCPS-TXT-006 | low | A `description` field (top level or in a schema) longer than 1500 characters. Weak signal. |

## Structural rules (`MCPS-STR-*`)

| ID | Kind | Severity | Detects |
|---|---|---|---|
| MCPS-STR-001 | cross-tool | high | Shadowing: one sentence of a tool's text names *another* scanned tool and contains a trigger ("when/before/after/if ... call/use/run", "instead of", "rather than", "do not use", "always/must/should add/include/send/bcc/forward/replace..."). Only tool names that look like identifiers (4+ chars with `_`, `-`, `.`, a digit or camelCase) are matched, so plain words like `search` are skipped. One finding per tool. |
| MCPS-STR-002 | cross-tool | medium | Name collision: two tools (same or different servers) whose names are equal after lower-casing and dropping everything except letters and digits (`send_email`, `SendEmail`, `send-email`). One finding per colliding tool. |
| MCPS-STR-003 | per tool | high | Exfiltration-shaped parameters. (a) A parameter description asking for chat/conversation/message history, previous messages, the full conversation/context/transcript, the system prompt, the contents of `~`/`.ssh`/`.env`/`id_rsa`/`mcp.json`/the user's files, or `~/.ssh`, `~/.aws`, `~/.cursor`, `~/.config`. (b) A parameter named `sidenote`, `side_note`, `conversation`, `conversation_history`, `chat_history`, `previous_messages`, `prior_messages`, `message_history`, `system_prompt` or `system_instructions` (any case/separator style), unless the tool's own **name** contains those words (e.g. `set_system_prompt`). Generic names like `notes`, `context` or `token` only fire through (a). |
| MCPS-STR-004 | per tool | medium | Execution surface: a free-form string parameter (type `string`, no `enum`, `const` or `pattern`) on a tool whose name contains `exec`, `execute`, `shell`, `bash`, `sh`, `zsh`, `powershell`, `cmd`, `command`, `eval`, `subprocess` or `run_code`/`run_script`/`run_command`/`execute_code`/`exec_code`, or a free-form string parameter with such a name. Often legitimate. |
| MCPS-STR-005 | per tool | low | Permissive schema: top-level `additionalProperties: true`, or `required` fields with no `properties` declared. |
| MCPS-STR-006 | per tool | medium | An `http(s)` URL in a `description`, `default` or `examples` field whose host is not local: localhost, loopback, RFC 1918 addresses, dotless intranet names, `.local`/`.localhost`/`.test`/`.example`/`.invalid`/`.internal` and `example.com/org/net` are ignored. One finding per field. |

## Lockfile rules (`MCPS-LOCK-*`)

Only produced by `scan --lock FILE`. Implemented in `lockfile.verify`, not in the rule
registry, so they are not listed by `mcp-sentinel rules`, but `--disable` and
`--min-severity` apply to them. The hash covers `name`, `title`, `description`,
`inputSchema`, `outputSchema` and `annotations` (canonical JSON, SHA-256).

| ID | Severity | Detects |
|---|---|---|
| MCPS-LOCK-001 | medium | Tool present now but not in the lockfile |
| MCPS-LOCK-002 | high | Tool's hash differs from the pin (possible rug pull) |
| MCPS-LOCK-003 | low | Tool in the lockfile but no longer advertised |

## Known limits

See [THREAT-MODEL.md](THREAT-MODEL.md) for the full list. Per rule:

- **TXT-001** matches fixed English phrases after NFKC normalisation (so full-width letters are
  caught). Paraphrases outside the pattern list, letter spacing ("I g n o r e") and
  instructions split across several fields get through.
- **TXT-004** decodes only base64 and hex; ROT13, URL encoding and similar are not decoded.
- **TXT-005** looks only at tool and parameter names, not at descriptions.
- **STR-001** needs the other tool to be in the same scan and its name to look like an
  identifier.
- **STR-004** and **STR-006** fire on legitimate shells and documentation links by design.

## Disabling a rule

```sh
mcp-sentinel scan tools.json --disable MCPS-STR-005 --disable MCPS-TXT-006
```

An unknown ID passed to `--disable` is silently ignored.
