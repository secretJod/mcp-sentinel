# Architecture

```
 manifest.json ──► loader.load_file ─┐
                                     ├─► list[Tool] ──► scanner.scan_tools ──► list[Finding] ──► report.render_*
 --stdio CMD ───► live.fetch_stdio ──┘          │              ▲                    ▲
                                                │       rules registry         lockfile.verify (--lock)
                                                └──► lockfile.write_lock (pin)
```

## Modules (`src/mcp_sentinel/`)

| Module | Role |
|---|---|
| `models.py` | `Severity` (IntEnum, `info`..`critical`), `Tool` (frozen dataclass: `name`, `description`, `input_schema`, `server`; `qualified_name` is `server/name`), `Finding`. `Tool.text_fields()` walks the schema and returns `(location, text)` pairs such as `inputSchema.properties.path.description`. |
| `loader.py` | Parses the four accepted JSON shapes into `Tool`s. Raises `ManifestError` (a `ValueError`) on bad input. |
| `live.py` | `fetch_stdio(command)`: starts a stdio server, sends `initialize`, `notifications/initialized` and `tools/list` (protocol `2025-06-18`), skips non-JSON stdout lines, kills the process. No MCP SDK dependency. |
| `rules/__init__.py` | Registry: `TOOL_RULES` (per tool) and `SET_RULES` (whole tool list), filled by the `@tool_rule` / `@set_rule` decorators. `load_builtin_rules()` imports `text` and `structural`. |
| `rules/text.py`, `rules/structural.py` | The detectors (see [RULES.md](RULES.md)). |
| `scanner.py` | Runs every enabled rule, filters by minimum severity, sorts by severity (desc), tool, rule, location. |
| `lockfile.py` | `pin` / `verify`: SHA-256 over canonical JSON of `name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`; emits `MCPS-LOCK-*` findings. |
| `report.py` | Text, JSON and SARIF 2.1.0 renderers. |
| `cli.py` | `argparse` front end: `scan`, `pin`, `rules`. Maps errors to exit code 2. |

## Data flow of `scan`

1. `cli._load` reads every manifest, then runs `--stdio` if given.
2. `scan_tools` runs rules, skipping `--disable` IDs, and drops findings below `--min-severity`.
3. With `--lock`, `lockfile.verify` findings (also filtered by `--min-severity`) are added and
   everything is re-sorted.
4. The chosen renderer prints to stdout. The exit code is 1 if any finding is at or above
   `--fail-on`, else 0. `ManifestError`, `ValueError`, `OSError` and `RuntimeError` print to
   stderr and return 2.

## Design choices

- **No dependencies, no network.** Keeps install trivial and output deterministic.
- **Rules are plain functions.** Easy to read and test; one file per rule family so agents
  and contributors can work in parallel without conflicts.
- **Locations are JSON paths** into the tool definition so a finding can be traced back
  without line numbers (JSON dumps rarely have meaningful ones).
