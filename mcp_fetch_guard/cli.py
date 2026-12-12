"""Command line: `mcp-fetch-guard audit PATH` and `mcp-fetch-guard harness`."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .rules import RELEASE_URL, VULN, WARN, INFO, OK

COLORS = {VULN: "\033[1;31m", WARN: "\033[1;33m", INFO: "\033[1;36m", OK: "\033[1;32m"}
RESET, DIM, BOLD = "\033[0m", "\033[2m", "\033[1m"


def _use_color(stream) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return hasattr(stream, "isatty") and stream.isatty()


def print_report(root: str, findings, show_ok: bool, out=sys.stdout) -> None:
    color = _use_color(out)

    def c(code, text):
        return f"{code}{text}{RESET}" if color else text

    out.write(c(BOLD, f"mcp-fetch-guard {__version__}") + f"  scanning {root}\n")
    out.write(c(DIM, f"rules: {RELEASE_URL}") + "\n\n")
    shown = [f for f in findings if show_ok or f.severity != OK]
    if not findings:
        out.write("No mcp-server-fetch, mcp-server-git or server-filesystem references found.\n")
    for f in shown:
        tag = c(COLORS[f.severity], f"[{f.severity}]".ljust(6))
        out.write(f"{tag} {f.package} {c(BOLD, f.version)}\n")
        out.write(f"       {c(DIM, f.kind + ': ' + f.source)}\n")
        out.write(f"       {f.message}\n")
        if f.advisories:
            out.write(f"       {c(DIM, ', '.join(f.advisories))}\n")
        out.write("\n")
    counts = {s: sum(1 for f in findings if f.severity == s) for s in (VULN, WARN, INFO, OK)}
    out.write(
        "Summary: "
        + "  ".join(c(COLORS[s], f"{counts[s]} {s}") for s in (VULN, WARN, INFO, OK))
        + "\n"
    )
    fixes = []
    for f in findings:
        if f.severity in (VULN, WARN) and f.fix and f.fix not in fixes:
            fixes.append(f.fix)
    if fixes:
        out.write("\nFix:\n")
        for fx in fixes:
            out.write("  " + c(BOLD, fx) + "\n")


def cmd_audit(args) -> int:
    from .audit import audit, default_user_configs

    extra = list(args.config or [])
    if args.user_configs:
        extra += default_user_configs()
    findings = audit(args.path, extra)
    if args.json:
        json.dump(
            {
                "tool": "mcp-fetch-guard",
                "version": __version__,
                "rules": RELEASE_URL,
                "root": os.path.abspath(args.path),
                "findings": [f.as_dict() for f in findings],
            },
            sys.stdout,
            indent=2,
        )
        sys.stdout.write("\n")
    else:
        print_report(args.path, findings, args.show_ok)
    if any(f.severity == VULN for f in findings):
        return 1
    if args.strict and any(f.severity == WARN for f in findings):
        return 1
    return 0


def cmd_harness(args) -> int:
    from .harness import run

    return run(args.host, args.port, args.cap_mib, args.quiet)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcp-fetch-guard",
        description="Find MCP server versions fixed in modelcontextprotocol/servers v2.8.0.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("audit", help="scan a project folder (exit 1 if anything is vulnerable)")
    a.add_argument("path", nargs="?", default=".")
    a.add_argument("--json", action="store_true", help="machine-readable output")
    a.add_argument("--show-ok", action="store_true", help="also list versions that are fine")
    a.add_argument("--strict", action="store_true", help="exit 1 on warnings too")
    a.add_argument("--config", action="append", metavar="FILE", help="extra MCP config file to read")
    a.add_argument("--user-configs", action="store_true",
                   help="also read the usual Claude Desktop / Claude Code / Cursor / Windsurf configs in $HOME")
    a.set_defaults(func=cmd_audit)

    h = sub.add_parser("harness", help="localhost-only server that streams an empty gzip body")
    h.add_argument("--host", default="127.0.0.1")
    h.add_argument("--port", type=int, default=8765)
    h.add_argument("--cap-mib", type=int, default=32, help="hard cap per response (1-1024, default 32)")
    h.add_argument("--quiet", action="store_true")
    h.set_defaults(func=cmd_harness)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
