"""Reporting utilities (Markdown, JSON, terminal summary) for vibe-guard."""

from collections import Counter
from datetime import datetime, timezone
import json

from scanner.models import SEVERITY_RANK, Finding


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Sort findings by severity (high -> medium -> low), then area, file, and line."""
    return sorted(
        findings,
        key=lambda f: (SEVERITY_RANK.get(f.severity, 99), f.area, f.file, f.line, f.rule_id),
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


def render_markdown(findings: list[Finding], target: str, scan_date: str | None = None) -> str:
    """Render findings and summary as a Markdown report."""
    ordered = sort_findings(findings)
    summary = build_summary(ordered, target, scan_date)

    lines: list[str] = [
        "# Vibe-Guard Scan Report",
        "",
        f"- **Target:** `{summary['target']}`",
        f"- **Scan Date:** {summary['scan_date']}",
        f"- **Score:** {summary['score']}/100",
        f"- **Total Findings:** {summary['total_findings']}",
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
            lines.append(
                f"- **[{f.rule_id}] ({f.severity.upper()})** `{f.file}:{f.line}` — {f.message}"
            )
            lines.append(f"  - **Fix:** {f.suggested_fix}")
        lines.append("")

    return "\n".join(lines)


def render_json(findings: list[Finding], target: str, scan_date: str | None = None) -> str:
    """Render findings and summary as a formatted JSON string."""
    ordered = sort_findings(findings)
    payload = {
        "summary": build_summary(ordered, target, scan_date),
        "findings": [f.to_dict() for f in ordered],
    }
    return json.dumps(payload, indent=2) + "\n"


def render_terminal_summary(findings: list[Finding], target: str) -> str:
    """Render a concise terminal summary table."""
    ordered = sort_findings(findings)
    summary = build_summary(ordered, target)
    sev = summary["by_severity"]

    lines = [
        f"vibe-guard scan: {target}",
        f"Score: {summary['score']}/100 | Total: {summary['total_findings']} "
        f"(high: {sev['high']}, medium: {sev['medium']}, low: {sev['low']})",
    ]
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
