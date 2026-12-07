"""Minimal custom rule package for vibe-guard."""

from pathlib import Path

from scanner.models import Finding
from scanner.rules import CustomRule
from scanner.walker import JS_TS_EXTS, read_text_safe, rel_path


def check_no_fixme(root: Path, files: list[Path]) -> list[Finding]:
    """Flag FIXME comments in JS/TS source files."""
    findings: list[Finding] = []
    for path in files:
        if path.suffix.lower() not in JS_TS_EXTS:
            continue
        content = read_text_safe(path)
        if not content:
            continue
        for idx, line in enumerate(content.splitlines(), start=1):
            if "FIXME" in line:
                findings.append(
                    Finding(
                        area="design",
                        rule_id="CUSTOM001",
                        severity="low",
                        file=rel_path(path, root),
                        line=idx,
                        message="Leftover FIXME marker found in source file.",
                        suggested_fix="Resolve the FIXME or track it in your issue tracker before release.",
                    )
                )
    return findings


NO_TODO_RULE = CustomRule(
    rule_id="CUSTOM001",
    title="Leftover FIXME marker in source",
    area="design",
    severity="low",
    applies_to="JS/TS source files",
    remediation="Resolve the FIXME or track it in your issue tracker.",
    check=check_no_fixme,
)
