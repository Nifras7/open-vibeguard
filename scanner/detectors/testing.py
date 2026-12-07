"""Testing coverage and quality detector for vibe-guard (TEST001-TEST003)."""

import json
from pathlib import Path
import re

from scanner.models import Finding
from scanner.walker import JS_TS_EXTS, is_test_file, iter_files, read_text_safe, rel_path

_CONFIG_NAME_RE = re.compile(
    r"(?:\.config\.|^(?:setupTests|test-setup|vite\.config|jest\.config|vitest\.config|eslint\.config)\.)",
    re.IGNORECASE,
)
_TEST_STEM_RE = re.compile(r"\.(?:test|spec)$", re.IGNORECASE)
_FAILURE_ASSERTION_RE = re.compile(
    r"\b(?:toThrow|toThrowError|rejects|40[0-9]|42[0-9]|50[0-9])\b"
    r"|['\"](?:error|invalid|unauthorized|forbidden|not found|bad request)['\"]",
    re.IGNORECASE,
)


def _base_stem(path: Path) -> str:
    stem = path.stem
    return _TEST_STEM_RE.sub("", stem).lower()


def scan(root: Path) -> list[Finding]:
    """Scan JS/TS files and package.json for testing gaps."""
    findings: list[Finding] = []

    js_files = iter_files(root, JS_TS_EXTS)
    test_files = [p for p in js_files if is_test_file(p)]
    source_files = [
        p for p in js_files if not is_test_file(p) and not _CONFIG_NAME_RE.search(p.name)
    ]

    tested_stems = {_base_stem(p) for p in test_files}

    # TEST001: Source/route file with no matching test file
    for src in source_files:
        if src.stem.lower() not in tested_stems:
            findings.append(
                Finding(
                    area="testing",
                    rule_id="TEST001",
                    severity="medium",
                    file=rel_path(src, root),
                    line=1,
                    message=f"Source file '{src.name}' has no matching test file.",
                    suggested_fix=f"Add a unit or integration test file (e.g., '{src.stem}.test{src.suffix}').",
                )
            )

    # TEST002: Test files with no failure or edge-case assertions
    for test_path in test_files:
        content = read_text_safe(test_path)
        if content is None:
            continue
        if not _FAILURE_ASSERTION_RE.search(content):
            findings.append(
                Finding(
                    area="testing",
                    rule_id="TEST002",
                    severity="low",
                    file=rel_path(test_path, root),
                    line=1,
                    message="Test file has no failure or edge-case assertions (only happy-path checks).",
                    suggested_fix="Add assertions for error/invalid inputs, rejected promises, or 4xx/5xx status codes.",
                )
            )

    # TEST003: package.json missing "test" script
    for pkg_path in iter_files(root, {".json"}):
        if pkg_path.name != "package.json":
            continue
        content = read_text_safe(pkg_path)
        if content is None:
            continue
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            continue
        scripts = data.get("scripts") if isinstance(data, dict) else None
        test_cmd = scripts.get("test") if isinstance(scripts, dict) else None
        if not test_cmd or (isinstance(test_cmd, str) and "no test specified" in test_cmd.lower()):
            findings.append(
                Finding(
                    area="testing",
                    rule_id="TEST003",
                    severity="medium",
                    file=rel_path(pkg_path, root),
                    line=1,
                    message="package.json does not define a working 'test' script.",
                    suggested_fix='Add a "test" script in package.json (e.g., "test": "vitest run" or "jest").',
                )
            )

    return findings
