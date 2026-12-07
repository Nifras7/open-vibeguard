"""Command-line interface for vibe-guard."""

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from scanner import __version__
from scanner.agent_guide import AGENT_PRESETS, render_agent_guide
from scanner.config import CONFIG_FILENAME, DEFAULT_CONFIG_TEMPLATE, ConfigError, load_config
from scanner.detectors import run_scan
from scanner.models import SEVERITY_RANK
from scanner.report import (
    filter_findings,
    render_json,
    render_markdown,
    render_terminal_summary,
    sort_findings,
)
from scanner.rules import ALL_PACKS, BUILTIN_RULES


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="vibe-guard",
        description="Local-first static scanner for AI-assisted codebases (React + Express JS/TS).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # scan
    scan_parser = subparsers.add_parser("scan", help="Scan a project directory (default: .)")
    scan_parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Path to the project directory to scan (default: .)",
    )
    scan_parser.add_argument(
        "--format",
        choices=["md", "json", "both"],
        default="md",
        help="Report format to write or print (default: md)",
    )
    scan_parser.add_argument(
        "--out",
        default=".",
        help="Output directory for generated reports (default: current directory)",
    )
    scan_parser.add_argument(
        "--stdout",
        action="store_true",
        help="Print the report directly to stdout instead of writing files (diagnostics go to stderr)",
    )
    scan_parser.add_argument(
        "--min-severity",
        choices=["low", "medium", "high"],
        default=None,
        help="Minimum severity to include (overrides vibeguard.toml; default: low)",
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=["low", "medium", "high"],
        default=None,
        help="Exit with code 1 if any finding is at or above this severity (overrides vibeguard.toml; default: high)",
    )
    scan_parser.add_argument(
        "--custom-rule",
        action="append",
        default=[],
        help="Explicitly enable an installed custom rule ID (repeatable)",
    )

    # init
    init_parser = subparsers.add_parser(
        "init",
        help="Create a default vibeguard.toml in the target directory (idempotent)",
    )
    init_parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target directory for vibeguard.toml (default: .)",
    )

    # list-rules
    rules_parser = subparsers.add_parser("list-rules", help="List built-in VibeGuard rules")
    rules_parser.add_argument(
        "--pack",
        choices=list(ALL_PACKS),
        default=None,
        help="Filter rules by pack",
    )
    rules_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )

    # agent-guide
    guide_parser = subparsers.add_parser(
        "agent-guide",
        help="Print copy-ready instructions for a coding agent (print-only)",
    )
    guide_parser.add_argument(
        "preset",
        choices=list(AGENT_PRESETS),
        help="Target agent preset",
    )

    return parser


def _cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    if not target.exists():
        print(f"Error: path does not exist: {args.path}", file=sys.stderr)
        return 2

    try:
        config = load_config(target)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    min_severity = args.min_severity or config.min_severity
    fail_on = args.fail_on or config.fail_on

    if args.stdout and args.format == "both":
        print(
            "Error: --stdout cannot be combined with --format both; choose md or json.",
            file=sys.stderr,
        )
        return 2

    raw_findings, coverage = run_scan(
        target,
        config=config,
        extra_custom_rules=args.custom_rule,
    )
    filtered = sort_findings(filter_findings(raw_findings, min_severity))
    target_label = str(Path(args.path))

    if args.stdout:
        if args.format == "json":
            sys.stdout.write(render_json(filtered, target_label, coverage=coverage))
        else:
            sys.stdout.write(render_markdown(filtered, target_label, coverage=coverage))
    else:
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)

        if args.format in {"md", "both"}:
            md_path = out_dir / "vibe-guard-report.md"
            md_path.write_text(
                render_markdown(filtered, target_label, coverage=coverage),
                encoding="utf-8",
            )

        if args.format in {"json", "both"}:
            json_path = out_dir / "vibe-guard-report.json"
            json_path.write_text(
                render_json(filtered, target_label, coverage=coverage),
                encoding="utf-8",
            )

        print(render_terminal_summary(filtered, target_label, coverage=coverage))

    fail_rank = SEVERITY_RANK[fail_on]
    has_failure = any(SEVERITY_RANK.get(f.severity, 99) <= fail_rank for f in filtered)
    return 1 if has_failure else 0


def _cmd_init(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    if not target.exists() or not target.is_dir():
        print(f"Error: target directory does not exist: {args.path}", file=sys.stderr)
        return 2

    config_path = target / CONFIG_FILENAME
    if config_path.exists():
        print(f"{CONFIG_FILENAME} already exists at {config_path}; preserved existing file.")
        return 0

    config_path.write_text(DEFAULT_CONFIG_TEMPLATE, encoding="utf-8")
    print(f"Created {config_path}")
    return 0


def _cmd_list_rules(args: argparse.Namespace) -> int:
    rules = [r for r in BUILTIN_RULES if args.pack is None or r.pack == args.pack]
    if args.format == "json":
        payload = [
            {
                "rule_id": r.rule_id,
                "title": r.title,
                "area": r.area,
                "severity": r.severity,
                "pack": r.pack,
                "applies_to": r.applies_to,
                "remediation": r.remediation,
                "heuristic": r.heuristic,
            }
            for r in rules
        ]
        print(json.dumps(payload, indent=2))
        return 0

    print(f"{'ID':<9} {'SEV':<7} {'PACK':<9} {'AREA':<11} TITLE")
    print("-" * 76)
    for r in rules:
        print(f"{r.rule_id:<9} {r.severity:<7} {r.pack:<9} {r.area:<11} {r.title}")
    return 0


def _cmd_agent_guide(args: argparse.Namespace) -> int:
    sys.stdout.write(render_agent_guide(args.preset))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "init":
        return _cmd_init(args)
    if args.command == "list-rules":
        return _cmd_list_rules(args)
    if args.command == "agent-guide":
        return _cmd_agent_guide(args)

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
