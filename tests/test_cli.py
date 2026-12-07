"""Tests for scanner.cli."""

import json
from pathlib import Path

from scanner.cli import main


def test_cli_exit_codes_and_filtering(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.js").write_text(
        'app.use(cors());\nconst x = eval("1+1");\n',
        encoding="utf-8",
    )
    (proj / "app.test.js").write_text(
        "test('handles error', () => { expect(() => { throw new Error('bad'); }).toThrow(); });\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"

    # High finding present -> exit 1 with default --fail-on high
    rc = main(["scan", str(proj), "--format", "both", "--out", str(out_dir)])
    assert rc == 1
    assert (out_dir / "vibe-guard-report.md").is_file()
    json_report = json.loads((out_dir / "vibe-guard-report.json").read_text(encoding="utf-8"))
    assert json_report["summary"]["total_findings"] == 2

    # Clean project -> exit 0
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "app.js").write_text("const ok = true;\n", encoding="utf-8")
    assert main(["scan", str(clean), "--out", str(out_dir)]) == 0


def test_cli_min_severity_filters_findings(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.js").write_text("app.use(cors());\n", encoding="utf-8")
    out_dir = tmp_path / "out"

    # Only medium finding; --min-severity high filters it out and exits 0
    rc = main(
        ["scan", str(proj), "--format", "json", "--out", str(out_dir), "--min-severity", "high"]
    )
    assert rc == 0
    data = json.loads((out_dir / "vibe-guard-report.json").read_text(encoding="utf-8"))
    assert data["summary"]["total_findings"] == 0
