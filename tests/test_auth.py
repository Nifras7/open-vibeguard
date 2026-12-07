"""Tests for scanner.detectors.auth (AUTH001-AUTH005)."""

from pathlib import Path

from scanner.detectors.auth import scan


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_auth001_missing_auth_middleware(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/routes/orders.js",
        "app.get('/api/orders', (req, res) => res.json([]));\n"
        "app.get('/health', (req, res) => res.json({ ok: true }));\n"
        "app.post('/login', (req, res) => res.json({ ok: true }));\n",
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "AUTH001"]
    assert len(findings) == 1
    assert "/api/orders" in findings[0].message

    clean = tmp_path / "clean"
    _write(
        clean,
        "src/routes/orders.js",
        "app.get('/api/orders', requireAuth, (req, res) => res.json([]));\n",
    )
    assert [f for f in scan(clean) if f.rule_id == "AUTH001"] == []


def test_auth002_idor_missing_ownership_check(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/routes/notes.js",
        "router.get('/notes/:id', requireAuth, async (req, res) => {\n"
        "  const note = await Note.findById(req.params.id);\n"
        "  res.json(note);\n"
        "});\n",
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "AUTH002"]
    assert len(findings) == 1

    clean = tmp_path / "clean"
    _write(
        clean,
        "src/routes/notes.js",
        "router.get('/notes/:id', requireAuth, async (req, res) => {\n"
        "  const note = await Note.findById(req.params.id);\n"
        "  if (note.userId !== req.user.id) return res.status(403).end();\n"
        "  res.json(note);\n"
        "});\n",
    )
    assert [f for f in scan(clean) if f.rule_id == "AUTH002"] == []


def test_auth003_plaintext_password(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/auth.js",
        "if (user.password === req.body.password) { return true; }\n",
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "AUTH003"]
    assert len(findings) == 1

    clean = tmp_path / "clean"
    _write(
        clean,
        "src/auth.js",
        "import bcrypt from 'bcryptjs';\n"
        "const ok = await bcrypt.compare(req.body.password, user.passwordHash);\n",
    )
    assert [f for f in scan(clean) if f.rule_id == "AUTH003"] == []


def test_auth004_jwt_without_expires_in(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/jwt.js",
        "const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET);\n",
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "AUTH004"]
    assert len(findings) == 1

    clean = tmp_path / "clean"
    _write(
        clean,
        "src/jwt.js",
        "const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: '15m' });\n",
    )
    assert [f for f in scan(clean) if f.rule_id == "AUTH004"] == []


def test_auth005_hardcoded_jwt_secret(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/jwt.js",
        'const token = jwt.sign({ id: 1 }, "my-hardcoded-jwt-secret", { expiresIn: "1h" });\n',
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "AUTH005"]
    assert len(findings) == 1

    clean = tmp_path / "clean"
    _write(
        clean,
        "src/jwt.js",
        'const token = jwt.sign({ id: 1 }, process.env.JWT_SECRET, { expiresIn: "1h" });\n',
    )
    assert [f for f in scan(clean) if f.rule_id == "AUTH005"] == []
