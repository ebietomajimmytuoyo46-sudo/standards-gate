"""Command line entry point."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from standards_gate import __version__, config, load, report
from standards_gate.engine import evaluate
from standards_gate.model import InputError
from standards_gate.rules import RULES

PASSED, BLOCKED, UNREADABLE = 0, 1, 2
FORMATS = {"text": report.text, "markdown": report.markdown, "json": report.as_json}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="standards-gate",
        description="Check infrastructure changes against your team's written standards.",
        epilog="Exit codes: 0 passed, 1 blocked, 2 the input could not be read.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="check a plan, manifests or both")
    check.add_argument("--plan", type=Path, help="output of: terraform show -json plan.tfplan")
    check.add_argument("--manifests", type=Path, nargs="+", default=[], help="files or folders")
    check.add_argument("--standards", type=Path, help="rule settings and waivers")
    check.add_argument("--format", choices=FORMATS, default="text")
    commands.add_parser("handbook", help="print the written standards as Markdown")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    # Windows consoles may default to an encoding that cannot print every resource name.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command == "handbook":
        print(report.handbook(RULES.values()))
        return PASSED
    # Passing because nothing was checked would be worse than failing.
    if not args.plan and not args.manifests:
        parser.error("give --plan, --manifests or both")

    today = datetime.now(UTC).date()
    try:
        standards = config.load(args.standards, today) if args.standards else config.Standards()
        changes = load.plan(args.plan) if args.plan else []
        manifests = load.manifests(args.manifests) if args.manifests else []
    except InputError as exc:
        print(f"standards-gate: {exc}", file=sys.stderr)
        return UNREADABLE

    result = evaluate(standards, changes, manifests, today)
    print(FORMATS[args.format](result))
    return BLOCKED if result.blocked else PASSED


if __name__ == "__main__":
    raise SystemExit(main())
