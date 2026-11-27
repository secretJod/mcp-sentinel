# Security policy

## Reporting

Please report vulnerabilities in mcp-sentinel itself privately through
[GitHub security advisories](https://github.com/secretJod/mcp-sentinel/security/advisories/new).
Do not open a public issue. Expect an acknowledgement within 7 days.

In scope: anything that makes scanning unsafe, such as code or network access from scanning a
file, crashes or hangs on hostile input, catastrophic regex backtracking, or output that echoes
invisible characters raw.

Detection gaps (an attack that isn't flagged) are welcome as regular issues; see
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) for the known ones.

## Supported versions

Only the latest release gets fixes.

## Note on `--stdio`

`scan --stdio` and `pin --stdio` start the command you give them. That is by design; only
use it on servers you would run anyway.
