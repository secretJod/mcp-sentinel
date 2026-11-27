"""mcp-sentinel: offline scanner for MCP tool-poisoning attacks."""

from mcp_sentinel.models import Finding, Severity, Tool
from mcp_sentinel.scanner import scan_tools

__all__ = ["Finding", "Severity", "Tool", "scan_tools"]
__version__ = "0.1.0"
