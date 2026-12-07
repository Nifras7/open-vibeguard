"""Tests for scanner.detectors.api_calls (API001-API006)."""

from pathlib import Path

from scanner.detectors.api_calls import scan


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_api001_react_component_direct_call(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/UserList.jsx",
        "import React from 'react';\n"
        "export function UserList() {\n"
        "  const load = async () => {\n"
        "    try { return await fetch('/api/users', { signal: AbortSignal.timeout(3000) }); } catch (e) {}\n"
        "  };\n"
        "  return <div>Users</div>;\n"
        "}\n",
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "API001"]
    assert len(findings) == 1

    clean = tmp_path / "clean"
    _write(
        clean,
        "src/services/users.js",
        "export async function fetchUsers() {\n"
        "  try { return await fetch('/api/users', { signal: AbortSignal.timeout(3000) }); } catch (e) {}\n"
        "}\n",
    )
    assert [f for f in scan(clean) if f.rule_id == "API001"] == []


def test_api002_missing_timeout(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/client.js",
        "async function getItems() {\n"
        "  try {\n"
        "    return await axios.get('https://example.com/items');\n"
        "  } catch (err) { throw err; }\n"
        "}\n",
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "API002"]
    assert len(findings) == 1

    clean = tmp_path / "clean"
    _write(
        clean,
        "src/client.js",
        "async function getItems() {\n"
        "  try {\n"
        "    return await axios.get('https://example.com/items', { timeout: 5000 });\n"
        "  } catch (err) { throw err; }\n"
        "}\n",
    )
    assert [f for f in scan(clean) if f.rule_id == "API002"] == []


def test_api003_missing_error_handling(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/api.js",
        "export async function load() {\n"
        "  const res = await fetch('/api/data', { signal: AbortSignal.timeout(3000) });\n"
        "  return res.json();\n"
        "}\n",
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "API003"]
    assert len(findings) == 1

    clean = tmp_path / "clean"
    _write(
        clean,
        "src/api.js",
        "export async function load() {\n"
        "  try {\n"
        "    const res = await fetch('/api/data', { signal: AbortSignal.timeout(3000) });\n"
        "    return res.json();\n"
        "  } catch (e) { return null; }\n"
        "}\n",
    )
    assert [f for f in scan(clean) if f.rule_id == "API003"] == []


def test_api004_call_in_loop(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/batch.js",
        "async function syncAll(ids) {\n"
        "  for (const id of ids) {\n"
        "    try { await axios.post('/api/sync', { id }, { timeout: 2000 }); } catch (e) {}\n"
        "  }\n"
        "}\n",
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "API004"]
    assert len(findings) == 1

    clean = tmp_path / "clean"
    _write(
        clean,
        "src/batch.js",
        "async function syncAll(ids) {\n"
        "  try { await axios.post('/api/sync-batch', { ids }, { timeout: 2000 }); } catch (e) {}\n"
        "}\n",
    )
    assert [f for f in scan(clean) if f.rule_id == "API004"] == []


def test_api005_use_effect_without_deps(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/Profile.tsx",
        "import { useEffect } from 'react';\n"
        "export function Profile() {\n"
        "  useEffect(() => {\n"
        "    fetch('/api/me');\n"
        "  });\n"
        "  return <div />;\n"
        "}\n",
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "API005"]
    assert len(findings) == 1
    assert findings[0].severity == "high"

    clean = tmp_path / "clean"
    _write(
        clean,
        "src/Profile.tsx",
        "import { useEffect } from 'react';\n"
        "export function Profile() {\n"
        "  useEffect(() => {\n"
        "    fetch('/api/me');\n"
        "  }, []);\n"
        "  return <div />;\n"
        "}\n",
    )
    assert [f for f in scan(clean) if f.rule_id == "API005"] == []


def test_api006_missing_retry_logic(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "src/service.js",
        "export async function ping() {\n"
        "  try { return await axios.get('/ping', { timeout: 1000 }); } catch (e) {}\n"
        "}\n",
    )
    findings = [f for f in scan(tmp_path) if f.rule_id == "API006"]
    assert len(findings) == 1
    assert findings[0].severity == "low"

    clean = tmp_path / "clean"
    _write(
        clean,
        "src/service.js",
        "export async function pingWithRetry(retries = 3) {\n"
        "  try { return await axios.get('/ping', { timeout: 1000 }); } catch (e) {}\n"
        "}\n",
    )
    assert [f for f in scan(clean) if f.rule_id == "API006"] == []
