"""Command-line interface for vibe-guard."""

import argparse
from pathlib import Path
import sys
from typing import Sequence

from scanner.detectors import run_all_detectors
from scanner.models import SEVERITY_RANK
from scanner.report import (
    filter_findings,
    render_json,
    render_markdown,
    render_terminal_summary,
    sort_findings,
)


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="vibe-guard",
        description="Scan React + Express (JS/TS) projects for common AI-generated code issues.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Scan a project directory")
    scan_parser.add_argument("path", help="Path to the project directory to scan")
    scan_parser.add_argument(
        "--format",
        choices=["md", "json", "both"],
        default="md",
        help="Report format to write (default: md)",
    )
    scan_parser.add_argument(
        "--out",
        default=".",
        help="Output directory for generated reports (default: current directory)",
    )
    scan_parser.add_argument(
        "--min-severity",
        choices=["low", "medium", "high"],
        default="low",
        help="Minimum severity to include in output (default: low)",
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=["low", "medium", "high"],
        default="high",
        help="Exit with code 1 if any finding is at or above this severity (default: high)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command != "scan":
        parser.print_help()
        return 2

    target = Path(args.path).resolve()
    if not target.exists():
        print(f"Error: path does not exist: {args.path}", file=sys.stderr)
        return 2

    raw_findings = run_all_detectors(target)
    filtered = sort_findings(filter_findings(raw_findings, args.min_severity))

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    target_label = str(Path(args.path))
    if args.format in {"md", "both"}:
        md_path = out_dir / "vibe-guard-report.md"
        md_path.write_text(render_markdown(filtered, target_label), encoding="utf-8")

    if args.format in {"json", "both"}:
        json_path = out_dir / "vibe-guard-report.json"
        json_path.write_text(render_json(filtered, target_label), encoding="utf-8")

    print(render_terminal_summary(filtered, target_label))

    fail_rank = SEVERITY_RANK[args.fail_on]
    has_failure = any(SEVERITY_RANK.get(f.severity, 99) <= fail_rank for f in filtered)
    return 1 if has_failure else 0


if __name__ == "__main__":
    sys.exit(main())
