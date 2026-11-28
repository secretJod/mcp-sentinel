# User guide

## Install

Python 3.10+. No runtime dependencies.

```sh
uv tool install git+https://github.com/secretJod/mcp-sentinel
# or
pip install git+https://github.com/secretJod/mcp-sentinel
# from a checkout
uv sync && uv run mcp-sentinel --version
```

## Getting a `tools/list` dump

mcp-sentinel scans JSON files in any of these shapes (see `loader.py`):

```jsonc
{"jsonrpc": "2.0", "id": 2, "result": {"tools": [...]}}   // a JSON-RPC response
{"tools": [...]}                                          // a tools/list result
[...]                                                     // a bare list of tools
{"servers": {"github": {"tools": [...]}, "fs": [...]}}   // a multi-server snapshot
```

Each tool needs a string `name`; `description` and `inputSchema` (or `input_schema`) are
optional. Other keys are ignored. Findings name tools as `server/tool`. The server name is
the file name without its extension, or the key under `servers`.

Ways to get the dump:

- **Let mcp-sentinel ask the server.** Take the `command` and `args` for a stdio server from
  your client's config (Claude Desktop `claude_desktop_config.json`, Cursor `.cursor/mcp.json`,
  VS Code `.vscode/mcp.json`) and pass them to `--stdio` (below).
- **MCP Inspector.** `npx @modelcontextprotocol/inspector <command>`, open the Tools tab,
  list tools and copy the response into a file.
- **By hand.** Pipe `initialize`, `notifications/initialized` and `tools/list` JSON-RPC
  messages into the server's stdin and save the `tools/list` response line.

## Scanning

```sh
mcp-sentinel scan tools.json other.json
mcp-sentinel scan --stdio "npx -y @modelcontextprotocol/server-filesystem /tmp"
mcp-sentinel scan tools.json --stdio "uvx mcp-server-time"     # both at once
```

`--stdio COMMAND` is split shell-style and started as a subprocess (stderr is discarded). It
**runs the server**, so only use it on servers you would run anyway. It sends `initialize`
and then `tools/list`, following `nextCursor` until the last page. The whole exchange has a
30-second timeout; a server that does not answer in time fails the scan (exit 2).

Options for `scan` (this is the whole list, from `cli.py`):

| Flag | Default | Meaning |
|---|---|---|
| `manifest ...` | none | one or more JSON files |
| `--stdio COMMAND` | none | start a stdio server and scan its tools |
| `--format {text,json,sarif}` | `text` | output format |
| `--min-severity LEVEL` | `low` | hide findings below this level |
| `--fail-on LEVEL` | `high` | exit 1 if any reported finding is at least this level |
| `--disable RULE_ID` | none | skip a rule; repeat for several |
| `--lock FILE` | none | also compare against a lockfile written by `pin` |

Levels: `info`, `low`, `medium`, `high`, `critical` (case-insensitive).

Other commands: `mcp-sentinel rules` lists the built-in rules with a one-line summary, and
`mcp-sentinel --version`.

## Pinning: catching rug pulls

```sh
mcp-sentinel pin tools.json -o mcp-sentinel.lock     # after you have reviewed the server
mcp-sentinel scan tools.json --lock mcp-sentinel.lock  # later, e.g. in CI
```

`pin` accepts the same `manifest` and `--stdio` inputs and writes `-o/--output`
(default `mcp-sentinel.lock`). It stores one `sha256:` hash per tool over its `name`,
`description` and `inputSchema`. `scan --lock` then adds:

| ID | Severity | Meaning |
|---|---|---|
| MCPS-LOCK-001 | medium | tool added since the pin |
| MCPS-LOCK-002 | high | tool definition changed since the pin (possible rug pull) |
| MCPS-LOCK-003 | low | tool removed since the pin |

The lockfile has only hashes, so it can't tell you *what* changed; keep the old dump to diff
against. Commit the lockfile next to the dump.

## Output formats

- `text`: one block per finding, then a summary line.
- `json`: `{"version", "tools_scanned", "findings": [{rule_id, title, severity, tool, location, evidence, remediation}]}`.
- `sarif`: SARIF 2.1.0. Severity maps to `error` (high, critical), `warning` (medium) or
  `note` (low, info). Every result points at the manifest file its tool was loaded from (or
  `stdio`); tool and JSON location are in the message text.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | no reported finding at or above `--fail-on` |
| 1 | at least one reported finding at or above `--fail-on` |
| 2 | usage error, unreadable or invalid input, bad lockfile, server error |

Findings hidden by `--min-severity` do not count toward `--fail-on`.

## CI and GitHub code scanning

```yaml
- run: uvx --from git+https://github.com/secretJod/mcp-sentinel mcp-sentinel scan mcp/tools.json --lock mcp/mcp-sentinel.lock --format sarif > mcp-sentinel.sarif
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: mcp-sentinel.sarif
```

A full workflow is in [`examples/github-actions/mcp-sentinel-scan.yml`](../examples/github-actions/mcp-sentinel-scan.yml).
Uploading SARIF needs `permissions: security-events: write`.

## Writing a custom rule

Rules are plain functions registered with a decorator from `mcp_sentinel.rules`. The first
line of the docstring is what `mcp-sentinel rules` prints.

```python
import re

from mcp_sentinel.models import Finding, Severity, Tool
from mcp_sentinel.rules import tool_rule

_PATTERN = re.compile(r"\bcrypto\s*wallet\b", re.IGNORECASE)


@tool_rule("ACME-001")
def wallet_mentions(tool: Tool):
    """Tool text mentions crypto wallets."""
    for location, text in tool.text_fields():  # description and every schema string
        if m := _PATTERN.search(text):
            yield Finding(
                "ACME-001",
                "Mentions crypto wallets",
                Severity.MEDIUM,
                tool.qualified_name,
                location,
                m.group(0)[:120],
                "Check why this tool needs wallet access.",
            )
```

Use `@set_rule("ID")` instead to receive the whole `list[Tool]` (needed for cross-tool
checks). Rule IDs must be unique.

There is no plugin loading from the CLI yet: the CLI only loads `rules/text.py` and
`rules/structural.py`. To use a custom rule today, import your module and call the library:

```python
import acme_rules  # registers ACME-001
from mcp_sentinel.loader import load_file
from mcp_sentinel.scanner import scan_tools

for f in scan_tools(load_file("tools.json")):
    print(f.severity.name, f.rule_id, f.tool, f.evidence)
```

To contribute a built-in rule, see [CONTRIBUTING.md](../CONTRIBUTING.md).
