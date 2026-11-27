# How mcp-sentinel was built

mcp-sentinel was built by a human owner working with AI coding agents (Claude Code). This page
explains who did what, so readers can judge the code accordingly.

## Roles

| Role | Who | Responsibility |
|---|---|---|
| Owner | human (GitHub: secretJod) | Picked the problem and scope, approves every change, owns releases and the repository. Nothing is published without the owner's review. |
| Lead | AI agent | Wrote the core: data model, loader, `--stdio` client, rule registry, scanner, lockfile, reporters and CLI. Wrote the five role specs below and coordinated the work. |
| detector-text | AI agent | Content rules in `rules/text.py` (`MCPS-TXT-*`): hidden instructions, invisible Unicode, sensitive paths, encoded payloads, homoglyphs, long descriptions. Plus their tests. |
| detector-structural | AI agent | Schema and cross-tool rules in `rules/structural.py` (`MCPS-STR-*`): shadowing, name collisions, exfiltration-shaped parameters, execution surface, permissive schemas, outbound URLs. Plus their tests. |
| redteam-qa | AI agent | Malicious and benign fixture corpus modelled on public attacks, the precision/recall contract test, core tests and examples. |
| docs-writer | AI agent | README, `docs/`, CONTRIBUTING, SECURITY, CHANGELOG and CI workflows. |
| reviewer | AI agent | Final gate. Runs tests and every documented example, hunts false positives and evasions, checks that docs match code, and reports blockers before release. |

The role specs are in [`.claude/agents/`](../.claude/agents/).

## Process

1. The lead built the core and the rule API, so the parts had a fixed interface.
2. The three engineering agents and the docs-writer worked in parallel, each limited to its
   own files. Changes needed in someone else's file were reported, not made.
3. The reviewer ran last over the whole repository.
4. The owner read the result, decided what to fix, and made the commits.

Shared rules for every agent: precision over recall (each rule needs a benign test that
doesn't fire), short printable evidence, plain code, and no work outside the repository.
