"""Detector registry for vibe-guard."""

from pathlib import Path

from scanner.models import Finding
from scanner.detectors import security


def run_all_detectors(root: Path) -> list[Finding]:
    """Run all enabled detectors against root and return combined findings."""
    findings: list[Finding] = []
    findings.extend(security.scan(root))
    return findings
