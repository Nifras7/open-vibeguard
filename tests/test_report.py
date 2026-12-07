"""Tests for scanner.report."""

import json

from scanner.models import Finding
from scanner.report import compute_score, render_json, render_markdown, sort_findings


def _sample_findings() -> list[Finding]:
    return [
        Finding("design", "DES001", "low", "src/b.js", 10, "Too long", "Split file"),
        Finding("security", "SEC001", "high", "src/a.js", 3, "Secret", "Use env"),
        Finding("api_calls", "API001", "medium", "src/c.jsx", 5, "Fetch", "Move to service"),
    ]


def test_compute_score() -> None:
    findings = _sample_findings()
    # 100 - (10 + 4 + 1) = 85
    assert compute_score(findings) == 85

    many_high = [Finding("security", "SEC001", "high", "a.js", i, "m", "f") for i in range(15)]
    assert compute_score(many_high) == 0


def test_sort_findings_order() -> None:
    ordered = sort_findings(_sample_findings())
    assert [f.severity for f in ordered] == ["high", "medium", "low"]


def test_render_json_structure() -> None:
    raw = render_json(_sample_findings(), "my-app", scan_date="2026-01-01 00:00:00 UTC")
    data = json.loads(raw)
    assert data["summary"]["score"] == 85
    assert data["summary"]["total_findings"] == 3
    assert len(data["findings"]) == 3
    assert data["findings"][0]["rule_id"] == "SEC001"


def test_render_markdown_contains_sections() -> None:
    md = render_markdown(_sample_findings(), "my-app", scan_date="2026-01-01 00:00:00 UTC")
    assert "# Vibe-Guard Scan Report" in md
    assert "**Score:** 85/100" in md
    assert "### security" in md
    assert "[SEC001]" in md
