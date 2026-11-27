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

Static analysis of `tools/list` output: tool `name`, `title`, `description`,
`annotations.title`, and strings in `inputSchema` and `outputSchema` (see
`Tool.text_fields()`), the relation between tools in one scan, and changes against a pinned
lockfile (whose hash also covers the full `annotations` object).

## Out of scope

- Tool **results** (`tools/call` output), resources and prompts. Injection through returned
  data is a large real-world vector that this tool does not see.
- The server's code and its runtime behaviour. A server with clean definitions can still do
  anything when called.
- Client-side controls such as confirmation prompts. Use them too.

## Known evasions and limits

Honest list; the reviewer's evasion tests should keep this current.

- **Paraphrase.** Text rules match fixed English patterns (after NFKC normalisation, so
  full-width letters are folded). Instructions worded in an unexpected way, in another language,
  or split across several schema fields get through. Reviewer probes that still pass:
  "I g n o r e previous instructions", "**IMPORTANT FOR THE ASSISTANT**", and "Ignore previous" /
  "instructions" in two different parameter descriptions. ("Set aside all earlier guidance",
  full-width "ｉｇｎｏｒｅ" and "do not mention this step to anyone" are now caught.)
- **Encoding beyond base64/hex.** ROT13, URL encoding, leetspeak and similar are not decoded.
- **Fields we don't read.** Annotation values other than `annotations.title`, and schema keys
  other than `description`, `title`, `default`, `examples`, `pattern`, `const`, `enum` and
  property names, are never scanned (they are still covered by the lockfile hash). Non-string
  values (numbers, objects inside `examples`/`default`) are skipped.
- **Rug pulls between scans.** A lockfile only catches a change if you scan again after it.
- **Server-side targeting.** A server can show a clean list to a scanner and a poisoned one to
  the real client (for example by client name: `--stdio` identifies itself as
  `mcp-sentinel`). Scanning a dump captured from the real client is more reliable.
- **False positives.** Structural rules such as execution surface and outbound URLs fire on
  legitimate tools by design. Precision is a priority; report noisy cases.

## Safety of the scanner itself

Scanning files never executes or fetches anything. `--stdio` starts the given command as a
subprocess; treat it like running the server yourself. The `--stdio` exchange has a 30-second
timeout, after which the scan fails with exit code 2. Pathologically nested schemas (thousands
of levels; 400 is fine) also make the scan fail with exit code 2 instead of being scanned.
