"""Targeted tests for VibeGuard changed-code review and CI gating."""

import json
from pathlib import Path
import subprocess

from pytest import CaptureFixture

from scanner.cli import main


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout.strip()


def _init_baseline_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")

    (repo / "app.js").write_text("export function calc(x) { return eval(x); }\n", encoding="utf-8")
    (repo / "app.test.js").write_text(
        'test("err", () => { expect(() => { throw new Error("bad"); }).toThrow(); });\n',
        encoding="utf-8",
    )
    _git(repo, "add", "app.js", "app.test.js")
    _git(repo, "commit", "-m", "Baseline with SEC002")
    return repo


def test_review_existing_backlog_passes_and_new_high_fails_then_fix_passes(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    repo = _init_baseline_repo(tmp_path)

    # 1. Green: existing high-severity SEC002 backlog does not fail review
    rc = main(["review", str(repo), "--base", "main", "--format", "json", "--stdout"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["schema_version"] == "0.1"
    assert data["gate_passed"] is True
    assert data["counts"]["new"] == 0
    assert data["counts"]["existing"] == 1
    assert data["findings"][0]["rule_id"] == "SEC002"
    assert data["findings"][0]["status"] == "existing"

    # 2. Red: introduce new high-severity API005 finding in untracked/new file
    _git(repo, "checkout", "-b", "feat/ui")
    (repo / "Dashboard.jsx").write_text(
        'import React, { useEffect } from "react";\n'
        "export function Dashboard() {\n"
        "  useEffect(() => {\n"
        '    fetch("/api/orders");\n'
        "  });\n"
        "  return <div />;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "Dashboard.test.jsx").write_text(
        'test("err", () => { expect("error").toBe("error"); });\n',
        encoding="utf-8",
    )

    rc = main(["review", str(repo), "--base", "main", "--format", "json", "--stdout"])
    assert rc == 1
    red = json.loads(capsys.readouterr().out)
    assert red["gate_passed"] is False
    new_rules = [f["rule_id"] for f in red["findings"] if f["status"] == "new"]
    assert "API005" in new_rules
    api005 = next(f for f in red["findings"] if f["rule_id"] == "API005")
    assert api005["remediation"]
    assert api005["verification"]
    assert api005["heuristic"] is True

    # 3. Green: fix API005 by adding dependency array []
    (repo / "Dashboard.jsx").write_text(
        'import React, { useEffect } from "react";\n'
        "export function Dashboard() {\n"
        "  useEffect(() => {\n"
        '    fetch("/api/orders");\n'
        "  }, []);\n"
        "  return <div />;\n"
        "}\n",
        encoding="utf-8",
    )
    rc = main(["review", str(repo), "--base", "main", "--format", "json", "--stdout"])
    assert rc == 0
    green = json.loads(capsys.readouterr().out)
    assert green["gate_passed"] is True
    assert green["counts"]["new_by_severity"]["high"] == 0
    assert green["counts"]["existing"] >= 1


def test_review_shifted_lines_and_git_rename_stay_existing(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    repo = _init_baseline_repo(tmp_path)
    _git(repo, "checkout", "-b", "feat/refactor")

    # Shift line numbers and rename app.js -> core.js + app.test.js -> core.test.js
    (repo / "app.js").write_text(
        "// header 1\n// header 2\nexport function calc(x) { return eval(x); }\n",
        encoding="utf-8",
    )
    _git(repo, "mv", "app.js", "core.js")
    _git(repo, "mv", "app.test.js", "core.test.js")

    rc = main(["review", str(repo), "--base", "main", "--format", "json", "--stdout"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["counts"]["new"] == 0
    assert data["counts"]["existing"] == 1
    assert data["findings"][0]["file"] == "core.js"
    assert data["findings"][0]["line"] == 3


def test_review_config_threshold_and_cli_override(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    repo = _init_baseline_repo(tmp_path)
    _git(repo, "checkout", "-b", "feat/cors")
    (repo / "vibeguard.toml").write_text('fail_on = "medium"\n', encoding="utf-8")
    (repo / "server.js").write_text("app.use(cors());\n", encoding="utf-8")
    (repo / "server.test.js").write_text(
        'test("err", () => { expect("error").toBe("error"); });\n',
        encoding="utf-8",
    )

    # Configured fail_on = "medium" fails on new SEC004 (medium)
    assert main(["review", str(repo), "--base", "main", "--format", "json", "--stdout"]) == 1
    capsys.readouterr()

    # Explicit --fail-on high overrides vibeguard.toml -> passes
    assert (
        main(["review", str(repo), "--base", "main", "--fail-on", "high", "--format", "json", "--stdout"])
        == 0
    )
    capsys.readouterr()


def test_review_missing_base_and_non_git_errors(
    tmp_path: Path, capsys: CaptureFixture[str]
) -> None:
    repo = _init_baseline_repo(tmp_path)
    assert main(["review", str(repo), "--base", "does-not-exist"]) == 2
    assert "could not be resolved" in capsys.readouterr().err.lower()

    non_git = tmp_path / "plain"
    non_git.mkdir()
    assert main(["review", str(non_git), "--base", "main"]) == 2
    assert "not inside a git repository" in capsys.readouterr().err.lower()
