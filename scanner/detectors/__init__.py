"""Detector registry for vibe-guard."""

from pathlib import Path

from scanner.detectors import api_calls, auth, security
from scanner.models import Finding


def run_all_detectors(root: Path) -> list[Finding]:
    """Run all enabled detectors against root and return combined findings."""
    findings: list[Finding] = []
    findings.extend(security.scan(root))
    findings.extend(api_calls.scan(root))
    findings.extend(auth.scan(root))
    return findings
