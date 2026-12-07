"""Recall and false-positive checks against samples/bad-app and samples/clean-app."""

from pathlib import Path
import re

from scanner.detectors import run_all_detectors

REPO_ROOT = Path(__file__).resolve().parent.parent
BAD_APP = REPO_ROOT / "samples" / "bad-app"
CLEAN_APP = REPO_ROOT / "samples" / "clean-app"
EXPECTED_MD = BAD_APP / "EXPECTED.md"


def _parse_expected_table(md_path: Path) -> list[tuple[str, str, int]]:
    rows: list[tuple[str, str, int]] = []
    row_re = re.compile(r"^\|\s*([A-Z]+\d+)\s*\|\s*([^|\s]+)\s*\|\s*(\d+)\s*\|")
    for line in md_path.read_text(encoding="utf-8").splitlines():
        m = row_re.match(line)
        if m:
            rows.append((m.group(1), m.group(2), int(m.group(3))))
    return rows


def test_bad_app_recall_matches_expected_md() -> None:
    expected = _parse_expected_table(EXPECTED_MD)
    assert len(expected) == 23

    findings = run_all_detectors(BAD_APP)
    found_triples = {(f.rule_id, f.file, f.line) for f in findings}

    missing = [item for item in expected if item not in found_triples]
    assert missing == [], f"Missed planted flaws: {missing}"


def test_clean_app_has_zero_high_severity_findings() -> None:
    findings = run_all_detectors(CLEAN_APP)
    high = [f for f in findings if f.severity == "high"]
    assert high == [], f"Unexpected high-severity findings in clean-app: {high}"
