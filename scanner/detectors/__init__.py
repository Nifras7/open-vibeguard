"""Detector registry and scan orchestration for vibe-guard."""

from pathlib import Path

from scanner.config import VibeGuardConfig
from scanner.detectors import api_calls, auth, design, security, testing
from scanner.models import Finding
from scanner.rules import RULES_BY_ID, CustomRule, load_installed_custom_rules
from scanner.stacks import CoverageInfo, resolve_coverage
from scanner.walker import _matches_any, iter_files


def run_all_detectors(root: Path) -> list[Finding]:
    """Run all built-in detectors against root and return combined findings."""
    findings: list[Finding] = []
    findings.extend(security.scan(root))
    findings.extend(api_calls.scan(root))
    findings.extend(auth.scan(root))
    findings.extend(testing.scan(root))
    findings.extend(design.scan(root))
    return [f.redacted() for f in findings]


def run_scan(
    root: Path,
    config: VibeGuardConfig | None = None,
    extra_custom_rules: list[str] | tuple[str, ...] = (),
) -> tuple[list[Finding], CoverageInfo]:
    """Run stack-aware scan respecting vibeguard.toml and custom rule selection."""
    cfg = config or VibeGuardConfig()
    coverage = resolve_coverage(
        root,
        enabled_packs=cfg.enabled_packs,
        disabled_rules=cfg.disabled_rules,
    )
    active_pack_set = set(coverage.active_packs)
    disabled_set = set(cfg.disabled_rules)

    raw_findings = run_all_detectors(root)

    selected_custom_ids = list(dict.fromkeys([*cfg.custom_rules, *extra_custom_rules]))
    custom_rules: list[CustomRule] = load_installed_custom_rules(selected_custom_ids)
    if custom_rules:
        scoped_files = iter_files(root, include=cfg.include, exclude=cfg.exclude)
        for rule in custom_rules:
            raw_findings.extend(rule.check(root, scoped_files))

    filtered: list[Finding] = []
    for finding in raw_findings:
        if finding.rule_id in disabled_set:
            continue
        rule_def = RULES_BY_ID.get(finding.rule_id)
        if rule_def is not None and rule_def.pack not in active_pack_set:
            continue
        if cfg.include and not _matches_any(finding.file, cfg.include):
            continue
        if cfg.exclude and _matches_any(finding.file, cfg.exclude):
            continue
        filtered.append(finding.redacted())

    return filtered, coverage
