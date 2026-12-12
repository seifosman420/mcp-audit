import argparse
import sys

from . import __version__, report
from .checks import ALL_CHECKS
from .loader import load_tools

LEVELS = {"low": 0, "medium": 1, "high": 2}


def main(argv=None):
    p = argparse.ArgumentParser(prog="mcp-audit",
                                description="Static security audit of MCP tool definitions.")
    p.add_argument("path", help="JSON file with tool definitions")
    p.add_argument("--json", action="store_true", help="output JSON instead of text")
    p.add_argument("--fail-on", choices=["low", "medium", "high", "never"], default="high",
                   help="exit with code 1 if a finding at or above this severity exists (default: high)")
    p.add_argument("--version", action="version", version=f"mcp-audit {__version__}")
    args = p.parse_args(argv)

    server, tools = load_tools(args.path)
    findings = [f for check in ALL_CHECKS for f in check(tools)]
    print(report.to_json(server, findings) if args.json else report.to_text(server, findings))

    if args.fail_on == "never":
        return 0
    threshold = LEVELS[args.fail_on]
    return 1 if any(LEVELS.get(f.severity, 0) >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
