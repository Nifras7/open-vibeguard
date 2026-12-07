"""Tests for VibeGuard v0.1 framework features: config, CLI, redaction, coverage, and agent guides."""

import json
from pathlib import Path

from pytest import CaptureFixture

from scanner.cli import main
from scanner.models import Finding
from scanner.redact import redact_text


def test_init_idempotent_preserves_existing_config(tmp_path: Path) -> None:
    assert main(["init", str(tmp_path)]) == 0
    cfg = tmp_path / "vibeguard.toml"
    assert cfg.is_file()

    cfg.write_text('fail_on = "medium"\n', encoding="utf-8")
    assert main(["init", str(tmp_path)]) == 0
    assert cfg.read_text(encoding="utf-8") == 'fail_on = "medium"\n'


def test_config_precedence_and_invalid_config(tmp_path: Path, capsys: CaptureFixture[str]) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.js").write_text("app.use(cors());\n", encoding="utf-8")
    (proj / "app.test.js").write_text(
        "test('err', () => { expect(() => { throw new Error('x'); }).toThrow(); });\n",
        encoding="utf-8",
    )
    # Config sets fail_on = "medium" (SEC004 is medium -> exit 1)
    (proj / "vibeguard.toml").write_text('fail_on = "medium"\n', encoding="utf-8")
    assert main(["scan", str(proj), "--format", "json", "--stdout"]) == 1
    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert parsed["schema_version"] == "0.1"
    assert parsed["findings"][0]["heuristic"] is True

    # Explicit CLI --fail-on high overrides vibeguard.toml -> exit 0
    assert main(["scan", str(proj), "--format", "json", "--stdout", "--fail-on", "high"]) == 0
    capsys.readouterr()

    # Invalid config -> exit 2 with actionable stderr error
    (proj / "vibeguard.toml").write_text('unknown_key = 123\n', encoding="utf-8")
    assert main(["scan", str(proj)]) == 2
    err = capsys.readouterr().err
    assert "unknown key" in err.lower()


def test_disabled_rules_and_exclude_patterns(tmp_path: Path, capsys: CaptureFixture[str]) -> None:
    proj = tmp_path / "my app with spaces"
    proj.mkdir()
    (proj / "legacy").mkdir()
    (proj / "legacy" / "old.js").write_text('eval("1+1");\n', encoding="utf-8")
    (proj / "app.js").write_text("app.use(cors());\n", encoding="utf-8")
    (proj / "vibeguard.toml").write_text(
        'exclude = ["legacy/**"]\ndisabled_rules = ["SEC004", "TEST001"]\n',
        encoding="utf-8",
    )

    rc = main(["scan", str(proj), "--format", "json", "--stdout"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["total_findings"] == 0
    assert data["coverage"]["disabled_rules"] == ["SEC004", "TEST001"]


def test_unsupported_stack_reports_skipped_packs(tmp_path: Path, capsys: CaptureFixture[str]) -> None:
    py_repo = tmp_path / "py_only"
    py_repo.mkdir()
    (py_repo / "main.py").write_text("print('hello')\n", encoding="utf-8")

    rc = main(["scan", str(py_repo), "--format", "json", "--stdout"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["coverage"]["active_packs"] == ["repo"]
    skipped = {item["pack"]: item["reason"] for item in data["coverage"]["skipped_packs"]}
    assert set(skipped) == {"js-ts", "react", "express"}
    assert "No JavaScript/TypeScript" in skipped["js-ts"]


def test_list_rules_and_agent_guide(capsys: CaptureFixture[str]) -> None:
    assert main(["list-rules", "--format", "json"]) == 0
    rules = json.loads(capsys.readouterr().out)
    assert len(rules) == 23

    for preset in ("codex", "claude", "antigravity", "generic"):
        assert main(["agent-guide", preset]) == 0
        guide = capsys.readouterr().out
        assert "vibe-guard scan . --format json --stdout" in guide
        assert "heuristic" in guide.lower()


def test_credential_redaction() -> None:
    raw = 'Found AKIAIOSFODNN7EXAMPLE and sk-live-1234567890abcdef and password = "mySecretValue99"'
    redacted = redact_text(raw)
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "sk-live-1234567890abcdef" not in redacted
    assert "mySecretValue99" not in redacted

    f = Finding("security", "SEC001", "high", "a.js", 1, raw, "Use env")
    assert "AKIAIOSFODNN7EXAMPLE" not in f.redacted().message
