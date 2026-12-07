"""Tests for scanner.detectors.design (DES001-DES003)."""

from pathlib import Path

from scanner.detectors.design import scan


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_des001_file_over_300_lines(tmp_path: Path) -> None:
    _write(tmp_path, "src/big.js", "\n".join(f"const x{i} = {i};" for i in range(305)))
    findings = [f for f in scan(tmp_path) if f.rule_id == "DES001"]
    assert len(findings) == 1

    clean = tmp_path / "clean"
    _write(clean, "src/small.js", "\n".join(f"const x{i} = {i};" for i in range(50)))
    assert [f for f in scan(clean) if f.rule_id == "DES001"] == []


def test_des002_db_calls_in_route_without_service(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/routes/users.js",
        "router.get('/users', async (req, res) => {\n"
        "  const rows = await db.query('SELECT * FROM users');\n"
        "  res.json(rows);\n"
        "});\n",
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "DES002"]
    assert len(findings) == 1

    clean = tmp_path / "clean"
    _write(
        clean,
        "src/routes/users.js",
        "import { listUsers } from '../services/userService.js';\n"
        "router.get('/users', async (req, res) => {\n"
        "  res.json(await listUsers());\n"
        "});\n",
    )
    assert [f for f in scan(clean) if f.rule_id == "DES002"] == []


def test_des003_too_many_routes_in_file(tmp_path: Path) -> None:
    routes = "\n".join(f"router.get('/r{i}', handler{i});" for i in range(12))
    _write(tmp_path, "src/routes/all.js", routes)
    findings = [f for f in scan(tmp_path) if f.rule_id == "DES003"]
    assert len(findings) == 1

    clean = tmp_path / "clean"
    few_routes = "\n".join(f"router.get('/r{i}', handler{i});" for i in range(4))
    _write(clean, "src/routes/few.js", few_routes)
    assert [f for f in scan(clean) if f.rule_id == "DES003"] == []
