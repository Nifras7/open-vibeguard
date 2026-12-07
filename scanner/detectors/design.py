"""Design and architecture detector for vibe-guard (DES001-DES003)."""

from pathlib import Path
import re

from scanner.models import Finding
from scanner.walker import (
    JS_TS_EXTS,
    is_comment_line,
    is_test_file,
    iter_files,
    read_text_safe,
    rel_path,
)

_MAX_FILE_LINES = 300
_MAX_ROUTES_PER_FILE = 10

_ROUTE_DEF_RE = re.compile(r"\b(?:app|router)\.(?:get|post|put|patch|delete)\s*\(")
_DB_CALL_RE = re.compile(
    r"\.(?:query|execute|raw)\s*\("
    r"|\b(?:prisma|knex|mongoose)\.\w+"
    r"|\.(?:findById|findByPk|findOne|findMany|findUnique|findFirst|create|insert|updateOne|deleteOne)\s*\("
)
_SERVICE_IMPORT_RE = re.compile(
    r"(?:from\s+['\"][^'\"]*(?:service|repository|repo|dao)[^'\"]*['\"]"
    r"|require\s*\(\s*['\"][^'\"]*(?:service|repository|repo|dao)[^'\"]*['\"]\s*\))",
    re.IGNORECASE,
)


def scan(root: Path) -> list[Finding]:
    """Scan JS/TS files for structural and design issues."""
    findings: list[Finding] = []

    for path in iter_files(root, JS_TS_EXTS):
        if is_test_file(path):
            continue
        content = read_text_safe(path)
        if content is None:
            continue

        lines = content.splitlines()
        rpath = rel_path(path, root)

        # DES001: File over 300 lines
        if len(lines) > _MAX_FILE_LINES:
            findings.append(
                Finding(
                    area="design",
                    rule_id="DES001",
                    severity="low",
                    file=rpath,
                    line=_MAX_FILE_LINES + 1,
                    message=f"File has {len(lines)} lines (exceeds {_MAX_FILE_LINES}-line threshold).",
                    suggested_fix="Split this file into smaller, focused modules (e.g., separate routes, services, and helpers).",
                )
            )

        route_lines: list[int] = []
        first_db_line: int | None = None

        for idx, line in enumerate(lines, start=1):
            if is_comment_line(line):
                continue
            if _ROUTE_DEF_RE.search(line):
                route_lines.append(idx)
            if first_db_line is None and _DB_CALL_RE.search(line):
                first_db_line = idx

        # DES002: DB/query calls directly inside route handler files with no service/repository layer
        if route_lines and first_db_line is not None and not _SERVICE_IMPORT_RE.search(content):
            findings.append(
                Finding(
                    area="design",
                    rule_id="DES002",
                    severity="medium",
                    file=rpath,
                    line=first_db_line,
                    message="Database/query calls placed directly in a route handler file without a service or repository layer.",
                    suggested_fix="Extract database queries into a dedicated service or repository module and call it from the route.",
                )
            )

        # DES003: More than 10 routes in a single file
        if len(route_lines) > _MAX_ROUTES_PER_FILE:
            findings.append(
                Finding(
                    area="design",
                    rule_id="DES003",
                    severity="low",
                    file=rpath,
                    line=route_lines[_MAX_ROUTES_PER_FILE],
                    message=f"File defines {len(route_lines)} routes (exceeds {_MAX_ROUTES_PER_FILE}-route threshold).",
                    suggested_fix="Group routes by resource into separate Express Router modules.",
                )
            )

    return findings
