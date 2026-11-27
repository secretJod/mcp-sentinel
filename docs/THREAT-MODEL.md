# Threat model

## What we defend

A person or CI job about to connect an MCP client (Claude Desktop, Cursor, VS Code, a custom
agent) to one or more MCP servers. The asset at risk is what the model can reach: local files
and secrets, other servers' tools (email, chat, git), and the conversation itself.

## Attacker

The attacker controls, or has compromised, at least one MCP server the victim installs. They
can:

- write any tool name, description and input schema, including invisible Unicode and markup;
- serve different definitions at different times or to different users (rug pull, sleeper);
- rely on the victim also running trusted servers whose tools they want to hijack (shadowing);
- read whatever the model passes into their tool's arguments.

They cannot change the client or the model, and do not control the victim's machine.

## In scope

Static analysis of `tools/list` output: tool `name`, `description`, and strings in
`inputSchema` (see `Tool.text_fields()`), the relation between tools in one scan, and
changes against a pinned lockfile.

## Out of scope

- Tool **results** (`tools/call` output), resources and prompts. Injection through returned
  data is a large real-world vector that this tool does not see.
- The server's code and its runtime behaviour. A server with clean definitions can still do
  anything when called.
- `title`, `annotations` and `outputSchema` fields: currently not scanned and not covered by
  the lockfile hash (see "Known limits").
- Client-side controls such as confirmation prompts. Use them too.

## Known evasions and limits

Honest list; the reviewer's evasion tests should keep this current.

- **Paraphrase.** Text rules match fixed patterns. Instructions worded in an unexpected way,
  in another language, or split across several schema fields can get through.
- **Encoding beyond base64/hex.** ROT13, URL encoding, leetspeak and similar are not decoded
  (as planned in the detector specs).
- **Fields we don't read.** Text in `title`, `annotations`, `outputSchema`, or in schema keys
  other than `description`, `title`, `default`, `examples`, `pattern`, `enum` and property
  names is never scanned. Non-string `examples`/`default` values are skipped.
- **Rug pulls between scans.** A lockfile only catches a change if you scan again after it.
  Changes to `title`, `annotations` or `outputSchema` do not change the hash.
- **Server-side targeting.** A server can show a clean list to a scanner and a poisoned one to
  the real client (for example by client name: `--stdio` identifies itself as
  `mcp-sentinel`). Scanning a dump captured from the real client is more reliable.
- **Pagination.** `--stdio` reads only the first `tools/list` page and ignores `nextCursor`.
- **False positives.** Structural rules such as execution surface and outbound URLs fire on
  legitimate tools by design. Precision is a priority; report noisy cases.

## Safety of the scanner itself

Scanning files never executes or fetches anything. `--stdio` starts the given command as a
subprocess; treat it like running the server yourself. There is currently no read timeout in
`--stdio` mode, so a server that never answers will hang the scan.
