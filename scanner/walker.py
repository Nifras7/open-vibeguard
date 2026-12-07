"""File discovery and safe read utilities for vibe-guard."""

from fnmatch import fnmatch
from pathlib import Path
import re

SKIP_DIRS: frozenset[str] = frozenset(
    {
        "node_modules",
        ".git",
        "dist",
        "build",
        "coverage",
        ".next",
        "venv",
        ".venv",
        "__pycache__",
    }
)

JS_TS_EXTS: frozenset[str] = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
REACT_EXTS: frozenset[str] = frozenset({".jsx", ".tsx", ".js", ".ts"})

_TEST_FILE_RE = re.compile(r"\.(?:test|spec)\.(?:js|jsx|ts|tsx|mjs|cjs)$", re.IGNORECASE)


def _matches_any(rel_posix: str, patterns: tuple[str, ...] | list[str]) -> bool:
    for pattern in patterns:
        norm = pattern.replace("\\", "/").lstrip("./")
        if fnmatch(rel_posix, norm):
            return True
        if norm.endswith("/**") and rel_posix.startswith(norm[:-3]):
            return True
    return False


def iter_files(
    root: Path,
    extensions: frozenset[str] | set[str] | None = None,
    include: tuple[str, ...] | list[str] = (),
    exclude: tuple[str, ...] | list[str] = (),
) -> list[Path]:
    """Return sorted files under root, skipping excluded directories and globs."""
    if not root.exists():
        return []
    if root.is_file():
        if extensions is None or root.suffix.lower() in extensions:
            return [root]
        return []

    results: list[Path] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        rel_parts = rel.parts
        if any(part in SKIP_DIRS for part in rel_parts[:-1]):
            continue
        rel_posix = rel.as_posix()
        if include and not _matches_any(rel_posix, include):
            continue
        if exclude and _matches_any(rel_posix, exclude):
            continue
        if extensions is not None and path.suffix.lower() not in extensions:
            continue
        results.append(path)

    results.sort(key=lambda p: p.relative_to(root).as_posix())
    return results


def is_test_file(path: Path) -> bool:
    """Return True if path looks like a test or spec file."""
    if _TEST_FILE_RE.search(path.name):
        return True
    lower_parts = {part.lower() for part in path.parts[:-1]}
    return bool(lower_parts & {"__tests__", "tests", "test"})


def read_text_safe(path: Path) -> str | None:
    """Read file contents as UTF-8 with replacement, returning None on OS error."""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def rel_path(path: Path, root: Path) -> str:
    """Return POSIX relative path string from root."""
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def is_comment_line(line: str) -> bool:
    """Return True if a stripped line starts with a single-line or block comment prefix."""
    stripped = line.lstrip()
    return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
