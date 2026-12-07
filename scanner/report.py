"""Reporting utilities (Markdown, JSON, terminal summary) for vibe-guard."""

from collections import Counter
from datetime import datetime, timezone
import json

from scanner.models import SEVERITY_RANK, Finding
from scanner.rules import get_rule_definition
from scanner.stacks import CoverageInfo

SCHEMA_VERSION = "0.1"


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Sort findings deterministically by severity, area, file, line, rule_id, and message."""
    return sorted(
        findings,
        key=lambda f: (
            SEVERITY_RANK.get(f.severity, 99),
            f.area,
            f.file,
            f.line,
            f.rule_id,
            f.message,
        ),
    )


def filter_findings(findings: list[Finding], min_severity: str) -> list[Finding]:
    """Filter findings to those at or above min_severity."""
    threshold = SEVERITY_RANK.get(min_severity, 2)
    return [f for f in findings if SEVERITY_RANK.get(f.severity, 99) <= threshold]


def compute_score(findings: list[Finding]) -> int:
    """Compute health score: 100 - (high*10 + medium*4 + low*1), floored at 0."""
    counts = Counter(f.severity for f in findings)
    penalty = counts["high"] * 10 + counts["medium"] * 4 + counts["low"] * 1
    return max(0, 100 - penalty)


def build_summary(findings: list[Finding], target: str, scan_date: str | None = None) -> dict:
    """Build summary statistics dictionary for JSON and Markdown reports."""
    sev_counts = Counter(f.severity for f in findings)
    area_counts = Counter(f.area for f in findings)
    return {
        "target": target,
        "scan_date": scan_date or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "score": compute_score(findings),
        "total_findings": len(findings),
        "by_severity": {
            "high": sev_counts["high"],
            "medium": sev_counts["medium"],
            "low": sev_counts["low"],
        },
        "by_area": dict(sorted(area_counts.items())),
    }


def _coverage_dict(coverage: CoverageInfo | None) -> dict:
    if coverage is None:
        return {
            "detected_stacks": ["repo"],
            "active_packs": ["repo"],
            "skipped_packs": [],
            "disabled_rules": [],
        }
    return {
        "detected_stacks": list(coverage.detected_stacks),
        "active_packs": list(coverage.active_packs),
        "skipped_packs": list(coverage.skipped_packs),
        "disabled_rules": list(coverage.disabled_rules),
    }


def render_markdown(
    findings: list[Finding],
    target: str,
    scan_date: str | None = None,
    coverage: CoverageInfo | None = None,
) -> str:
    """Render findings and summary as a Markdown report."""
    ordered = sort_findings([f.redacted() for f in findings])
    summary = build_summary(ordered, target, scan_date)
    cov = _coverage_dict(coverage)

    lines: list[str] = [
        "# Vibe-Guard Scan Report",
        "",
        f"- **Target:** `{summary['target']}`",
        f"- **Scan Date:** {summary['scan_date']}",
        f"- **Score:** {summary['score']}/100",
        f"- **Total Findings:** {summary['total_findings']}",
        f"- **Active Packs:** {', '.join(cov['active_packs']) or 'none'}",
        "",
        "## Coverage",
        "",
        f"- **Detected Stacks:** {', '.join(cov['detected_stacks']) or 'none'}",
        f"- **Active Packs:** {', '.join(cov['active_packs']) or 'none'}",
    ]

    if cov["skipped_packs"]:
        for skipped in cov["skipped_packs"]:
            lines.append(f"- **Skipped Pack `{skipped['pack']}`:** {skipped['reason']}")
    if cov["disabled_rules"]:
        lines.append(f"- **Disabled Rules:** {', '.join(cov['disabled_rules'])}")

    lines.extend(
        [
            "",
            "## Summary by Severity",
            "",
            f"- **High:** {summary['by_severity']['high']}",
            f"- **Medium:** {summary['by_severity']['medium']}",
            f"- **Low:** {summary['by_severity']['low']}",
            "",
            "## Summary by Area",
            "",
        ]
    )

    if summary["by_area"]:
        for area, count in summary["by_area"].items():
            lines.append(f"- **{area}:** {count}")
    else:
        lines.append("- No findings detected.")

    lines.append("")
    lines.append("## Findings")
    lines.append("")

    if not ordered:
        lines.append("No issues found.")
        return "\n".join(lines) + "\n"

    grouped: dict[str, list[Finding]] = {}
    for finding in ordered:
        grouped.setdefault(finding.area, []).append(finding)

    for area in sorted(grouped):
        lines.append(f"### {area}")
        lines.append("")
        for f in grouped[area]:
            kind = " [heuristic]" if f.heuristic else ""
            lines.append(
                f"- **[{f.rule_id}] ({f.severity.upper()}){kind}** `{f.file}:{f.line}` — {f.message}"
            )
            lines.append(f"  - **Fix:** {f.suggested_fix}")
        lines.append("")

    return "\n".join(lines)


def render_json(
    findings: list[Finding],
    target: str,
    scan_date: str | None = None,
    coverage: CoverageInfo | None = None,
) -> str:
    """Render findings and summary as a formatted JSON string."""
    ordered = sort_findings([f.redacted() for f in findings])
    serialized = []
    for f in ordered:
        rule_def = get_rule_definition(f.rule_id)
        serialized.append(
            f.to_dict(
                title=rule_def.title if rule_def else None,
                remediation=rule_def.remediation if rule_def else None,
            )
        )
    payload = {
        "schema_version": SCHEMA_VERSION,
        "summary": build_summary(ordered, target, scan_date),
        "coverage": _coverage_dict(coverage),
        "findings": serialized,
    }
    return json.dumps(payload, indent=2) + "\n"


def render_terminal_summary(
    findings: list[Finding],
    target: str,
    coverage: CoverageInfo | None = None,
) -> str:
    """Render a concise terminal summary table."""
    ordered = sort_findings([f.redacted() for f in findings])
    summary = build_summary(ordered, target)
    sev = summary["by_severity"]
    cov = _coverage_dict(coverage)

    lines = [
        f"vibe-guard scan: {target}",
        f"Active packs: {', '.join(cov['active_packs']) or 'none'}",
    ]
    if cov["skipped_packs"]:
        skipped_str = "; ".join(f"{s['pack']} ({s['reason']})" for s in cov["skipped_packs"])
        lines.append(f"Skipped packs: {skipped_str}")
    lines.append(
        f"Score: {summary['score']}/100 | Total: {summary['total_findings']} "
        f"(high: {sev['high']}, medium: {sev['medium']}, low: {sev['low']})"
    )
    if summary["by_area"]:
        lines.append("-" * 60)
        lines.append(f"{'AREA':<14} {'HIGH':>6} {'MED':>6} {'LOW':>6} {'TOTAL':>7}")
        lines.append("-" * 60)
        for area in sorted(summary["by_area"]):
            area_findings = [f for f in ordered if f.area == area]
            c = Counter(f.severity for f in area_findings)
            lines.append(
                f"{area:<14} {c['high']:>6} {c['medium']:>6} {c['low']:>6} {len(area_findings):>7}"
            )
        lines.append("-" * 60)
    return "\n".join(lines)
