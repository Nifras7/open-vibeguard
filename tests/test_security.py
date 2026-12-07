"""Tests for scanner.detectors.security (SEC001-SEC006)."""

from pathlib import Path

from scanner.detectors.security import scan


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_sec001_flags_hardcoded_secrets(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/config.js",
        'const awsKey = "AKIAIOSFODNN7EXAMPLE";\n'
        'const stripeKey = "sk-live-1234567890abcdefghijklmnop";\n'
        'const dbPassword = "superSecretProdPassword123";\n',
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "SEC001"]
    assert len(findings) == 3
    assert all(f.severity == "high" for f in findings)


def test_sec001_ignores_env_placeholders_and_tests(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/config.js",
        'const apiKey = process.env.API_KEY;\n'
        'const placeholder = "your-key-here";\n'
        'const other = "changeme-in-prod";\n',
    )
    _write(
        tmp_path,
        "src/config.test.js",
        'const fakeKey = "AKIAIOSFODNN7EXAMPLE";\n',
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "SEC001"]
    assert findings == []


def test_sec002_eval_and_new_function(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/calc.js",
        "const x = eval(userInput);\nconst fn = new Function('a', 'return a');\n",
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "SEC002"]
    assert len(findings) == 2

    clean = tmp_path / "clean"
    _write(clean, "src/calc.js", "const data = JSON.parse(userInput);\n")
    assert [f for f in scan(clean) if f.rule_id == "SEC002"] == []


def test_sec003_sql_injection(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/db.js",
        'db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);\n'
        'db.execute("DELETE FROM users WHERE id = " + userId);\n',
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "SEC003"]
    assert len(findings) == 2

    clean = tmp_path / "clean"
    _write(clean, "src/db.js", 'db.query("SELECT * FROM users WHERE id = $1", [id]);\n')
    assert [f for f in scan(clean) if f.rule_id == "SEC003"] == []


def test_sec004_cors_wildcard_and_empty(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/app.js",
        'app.use(cors());\napp.use(cors({ origin: "*" }));\n',
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "SEC004"]
    assert len(findings) == 2

    clean = tmp_path / "clean"
    _write(clean, "src/app.js", "app.use(cors({ origin: process.env.ALLOWED_ORIGIN }));\n")
    assert [f for f in scan(clean) if f.rule_id == "SEC004"] == []


def test_sec005_tls_disabled(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/http.js",
        "const agent = new https.Agent({ rejectUnauthorized: false });\n"
        'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\n',
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "SEC005"]
    assert len(findings) == 2

    clean = tmp_path / "clean"
    _write(clean, "src/http.js", "const agent = new https.Agent({ rejectUnauthorized: true });\n")
    assert [f for f in scan(clean) if f.rule_id == "SEC005"] == []


def test_sec006_env_not_in_gitignore(tmp_path: Path) -> None:
    _write(tmp_path, ".env", "SECRET=123\n")
    _write(tmp_path, ".gitignore", "node_modules/\n")
    findings = [f for f in scan(tmp_path) if f.rule_id == "SEC006"]
    assert len(findings) == 1

    clean = tmp_path / "clean"
    _write(clean, ".env", "SECRET=123\n")
    _write(clean, ".gitignore", "node_modules/\n.env\n")
    assert [f for f in scan(clean) if f.rule_id == "SEC006"] == []
