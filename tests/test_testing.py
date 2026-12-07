"""Tests for scanner.detectors.testing (TEST001-TEST003)."""

from pathlib import Path

from scanner.detectors.testing import scan


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path 


def test_test001_missing_test_file(tmp_path: Path) -> None:
    _write(tmp_path, "src/orders.js", "export const list = () => [];\n")
    findings = [f for f in scan(tmp_path) if f.rule_id == "TEST001"]
    assert len(findings) == 1

    clean = tmp_path / "clean"
    _write(clean, "src/orders.js", "export const list = () => [];\n")
    _write(
        clean,
        "src/orders.test.js",
        "test('handles invalid', () => { expect(() => list(null)).toThrow(); });\n",
    )
    assert [f for f in scan(clean) if f.rule_id == "TEST001"] == []


def test_test002_missing_failure_assertions(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/math.test.js",
        "test('adds', () => { expect(1 + 1).toBe(2); });\n",
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "TEST002"]
    assert len(findings) == 1

    clean = tmp_path / "clean"
    _write(
        clean,
        "src/math.test.js",
        "test('throws on invalid input', () => { expect(() => div(1, 0)).toThrow(); });\n",
    )
    assert [f for f in scan(clean) if f.rule_id == "TEST002"] == []


def test_test003_missing_test_script(tmp_path: Path) -> None:
    _write(tmp_path, "package.json", '{"name": "app", "scripts": {"start": "node index.js"}}')
    findings = [f for f in scan(tmp_path) if f.rule_id == "TEST003"]
    assert len(findings) == 1

    clean = tmp_path / "clean"
    _write(clean, "package.json", '{"name": "app", "scripts": {"test": "jest"}}')
    assert [f for f in scan(clean) if f.rule_id == "TEST003"] == []
