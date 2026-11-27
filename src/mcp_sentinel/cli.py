"""Scan MCP tool definitions for poisoning, shadowing, exfiltration and rug pulls."""

from __future__ import annotations

import argparse
import sys

from mcp_sentinel import __version__, lockfile
from mcp_sentinel.loader import ManifestError, load_file
from mcp_sentinel.models import Severity, Tool
from mcp_sentinel.report import render_json, render_sarif, render_text
from mcp_sentinel.rules import SET_RULES, TOOL_RULES, load_builtin_rules
from mcp_sentinel.scanner import scan_tools


def _load(args: argparse.Namespace) -> list[Tool]:
    tools: list[Tool] = []
    for path in args.manifest:
        tools.extend(load_file(path))
    if getattr(args, "stdio", None):
        from mcp_sentinel.live import fetch_stdio

        tools.extend(fetch_stdio(args.stdio))
    if not tools and not args.manifest and not getattr(args, "stdio", None):
        raise ManifestError("give at least one manifest file or --stdio COMMAND")
    return tools


def _sources(args: argparse.Namespace) -> dict[str, str]:
    """Map each server name (the manifest's file stem) to the file it came from, for SARIF locations."""
    from pathlib import Path

    return {Path(p).stem: p for p in args.manifest}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-sentinel", description=__doc__)
    parser.add_argument("--version", action="version", version=f"mcp-sentinel {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    scan = sub.add_parser("scan", help="scan tool definitions for poisoning and risky patterns")
    scan.add_argument("manifest", nargs="*", help="tools/list JSON file(s)")
    scan.add_argument("--stdio", metavar="COMMAND", help="start a stdio MCP server and scan its tools")
    scan.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    scan.add_argument("--min-severity", default="low", help="lowest severity to report (default: low)")
    scan.add_argument("--fail-on", default="high", help="exit 1 if a finding is at least this severe")
    scan.add_argument("--disable", action="append", default=[], metavar="RULE_ID")
    scan.add_argument("--lock", metavar="FILE", help="also verify against a lockfile made by `pin`")

    pin = sub.add_parser("pin", help="write a lockfile with a hash of every tool definition")
    pin.add_argument("manifest", nargs="*")
    pin.add_argument("--stdio", metavar="COMMAND")
    pin.add_argument("-o", "--output", default="mcp-sentinel.lock")

    sub.add_parser("rules", help="list built-in rules")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "rules":
            load_builtin_rules()
            for rule_id in sorted([*TOOL_RULES, *SET_RULES]):
                fn = TOOL_RULES.get(rule_id) or SET_RULES[rule_id]
                print(f"{rule_id}  {(fn.__doc__ or '').strip().splitlines()[0] if fn.__doc__ else ''}")
            return 0
        tools = _load(args)
        if args.cmd == "pin":
            lockfile.write_lock(tools, args.output)
            print(f"Pinned {len(tools)} tool(s) to {args.output}")
            return 0

        min_sev, fail_on = Severity.parse(args.min_severity), Severity.parse(args.fail_on)
        findings = scan_tools(tools, min_severity=min_sev, disabled=frozenset(args.disable))
        if args.lock:
            findings += [
                f
                for f in lockfile.verify(tools, lockfile.read_lock(args.lock))
                if f.severity >= min_sev and f.rule_id not in args.disable
            ]
            findings.sort(key=lambda f: (-f.severity, f.tool, f.rule_id, f.location))
    except (ManifestError, ValueError, OSError, RuntimeError) as exc:
        print(f"mcp-sentinel: error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(render_json(findings, len(tools)))
    elif args.format == "sarif":
        print(render_sarif(findings, _sources(args)))
    else:
        sys.stdout.write(render_text(findings, len(tools)))
    return 1 if any(f.severity >= fail_on for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
