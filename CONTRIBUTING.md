# Contributing

Thanks for helping. Small, focused pull requests are easiest to review.

## Setup

```sh
git clone https://github.com/secretJod/mcp-sentinel && cd mcp-sentinel
uv sync
uv run pytest -q
uv run ruff check . && uv run ruff format --check .
```

## Adding or changing a rule

1. Put text rules in `src/mcp_sentinel/rules/text.py` (`MCPS-TXT-0xx`) and schema or
   cross-tool rules in `rules/structural.py` (`MCPS-STR-0xx`). Use `@tool_rule` or
   `@set_rule`; see [docs/GUIDE.md](docs/GUIDE.md#writing-a-custom-rule).
2. Read every string with `tool.text_fields()`, not just `description`.
3. Keep evidence at most 120 characters and printable: escape invisible characters
   (`​`), never echo them raw.
4. Add tests: at least one malicious case that fires and one realistic benign case that does
   not. False positives get a scanner uninstalled, so precision comes first.
5. If you add an attack fixture under `tests/fixtures/malicious/`, include a top-level
   `"_comment"` naming the attack and its public source. Benign fixtures go in
   `tests/fixtures/benign/` and must not produce anything at medium or above.
6. Update [docs/RULES.md](docs/RULES.md) and `CHANGELOG.md`.

## Style

Plain, readable Python: small functions, no clever metaprogramming, comments only where the
reason isn't obvious. No new runtime dependencies without discussion.

## Reporting bypasses

A detection bypass in a rule is a normal bug: open an issue with the tool JSON. A flaw that
makes the scanner itself unsafe (code execution, crash on input) goes to
[SECURITY.md](SECURITY.md).
