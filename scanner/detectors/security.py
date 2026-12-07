"""Security detector for vibe-guard (SEC001-SEC006)."""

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

_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_SK_KEY_RE = re.compile(r"\bsk-(?:live|test|proj|ant-)?[A-Za-z0-9_-]{20,}\b")
_SECRET_ASSIGN_RE = re.compile(
    r"(?:const|let|var)?\s*[\w$]*(?:key|secret|token|password|passwd|api_key|apikey|auth_token)[\w$]*"
    r"\s*[:=]\s*(['\"`])([^'\"`\n]{12,})\1",
    re.IGNORECASE,
)
_PLACEHOLDER_RE = re.compile(
    r"(?:changeme|change[-_]?me|your[-_]?(?:api[-_]?)?(?:key|secret|token|password)[-_]?here|"
    r"replace[-_]?me|placeholder|example|dummy|sample|test[-_]?secret|xxxx|\*{4,}|<[^>]+>|\$\{[^}]+\})",
    re.IGNORECASE,
)

_EVAL_RE = re.compile(r"\b(?:eval|new\s+Function)\s*\(")

_SQL_CALL_RE = re.compile(r"\.(?:query|execute|raw)\s*\(")
_SQL_KEYWORD_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b", re.IGNORECASE)
_TEMPLATE_INTERP_RE = re.compile(r"`[^`]*\$\{[^}]+\}[^`]*`")
_STRING_CONCAT_RE = re.compile(r"(?:['\"][^'\"]*['\"]\s*\+|\+\s*['\"][^'\"]*['\"])")

_CORS_WILDCARD_RE = re.compile(
    r"(?:origin\s*:\s*['\"]\*['\"]|Access-Control-Allow-Origin['\"]?\s*[:=,]\s*['\"]\*['\"])"
)
_CORS_EMPTY_RE = re.compile(r"\bcors\s*\(\s*\)")

_TLS_DISABLED_RE = re.compile(
    r"(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?)"
)


def _is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER_RE.search(value))


def _check_env_gitignore(root: Path) -> list[Finding]:
    """Check if .env files exist without being ignored in .gitignore."""
    findings: list[Finding] = []
    env_files = [
        p for p in iter_files(root)
        if p.name == ".env" or p.name.startswith(".env.") and not p.name.endswith(".example")
    ]
    if not env_files:
        return findings

    gitignore_path = root / ".gitignore"
    gitignore_text = read_text_safe(gitignore_path) if gitignore_path.is_file() else ""
    ignored = False
    if gitignore_text:
        for raw_line in gitignore_text.splitlines():
            entry = raw_line.strip()
            if not entry or entry.startswith("#"):
                continue
            if entry in {".env", ".env*", ".env.*", "*.env"}:
                ignored = True
                break

    if not ignored:
        for env_path in env_files:
            findings.append(
                Finding(
                    area="security",
                    rule_id="SEC006",
                    severity="medium",
                    file=rel_path(env_path, root),
                    line=1,
                    message=f"{env_path.name} is present but not excluded in .gitignore.",
                    suggested_fix="Add '.env' and '.env.*' to .gitignore and ensure the file is not tracked by git.",
                )
            )
    return findings


def scan(root: Path) -> list[Finding]:
    """Scan JS/TS files and .env configuration for security issues."""
    findings: list[Finding] = []
    findings.extend(_check_env_gitignore(root))

    for path in iter_files(root, JS_TS_EXTS):
        content = read_text_safe(path)
        if content is None:
            continue
        lines = content.splitlines()
        rpath = rel_path(path, root)
        test_file = is_test_file(path)

        for idx, line in enumerate(lines, start=1):
            if is_comment_line(line):
                continue

            # SEC001: Hardcoded secrets
            if not test_file and "process.env" not in line and "import.meta.env" not in line:
                if _AWS_KEY_RE.search(line) or _SK_KEY_RE.search(line):
                    findings.append(
                        Finding(
                            area="security",
                            rule_id="SEC001",
                            severity="high",
                            file=rpath,
                            line=idx,
                            message="Hardcoded API key or secret token detected.",
                            suggested_fix="Move the key to an environment variable and read it via process.env.<KEY_NAME>.",
                        )
                    )
                else:
                    match = _SECRET_ASSIGN_RE.search(line)
                    if match and not _is_placeholder(match.group(2)):
                        findings.append(
                            Finding(
                                area="security",
                                rule_id="SEC001",
                                severity="high",
                                file=rpath,
                                line=idx,
                                message="Hardcoded secret or credential string literal detected.",
                                suggested_fix="Replace the hardcoded literal with process.env.<SECRET_NAME> and load it from .env.",
                            )
                        )

            # SEC002: eval() or new Function()
            if _EVAL_RE.search(line):
                findings.append(
                    Finding(
                        area="security",
                        rule_id="SEC002",
                        severity="high",
                        file=rpath,
                        line=idx,
                        message="Dynamic code execution via eval() or new Function() detected.",
                        suggested_fix="Remove eval()/new Function() and use JSON.parse(), a safe expression parser, or explicit functions.",
                    )
                )

            # SEC003: SQL string concatenation or template interpolation in query/execute
            if _SQL_CALL_RE.search(line):
                window = "\n".join(lines[idx - 1 : min(len(lines), idx + 3)])
                has_interp = bool(_TEMPLATE_INTERP_RE.search(window))
                has_concat = bool(_STRING_CONCAT_RE.search(window) and _SQL_KEYWORD_RE.search(window))
                if has_interp or has_concat:
                    findings.append(
                        Finding(
                            area="security",
                            rule_id="SEC003",
                            severity="high",
                            file=rpath,
                            line=idx,
                            message="Possible SQL injection: query built with string concatenation or template interpolation.",
                            suggested_fix="Use parameterized queries (e.g., db.query('SELECT ... WHERE id = $1', [id])).",
                        )
                    )

            # SEC004: CORS wildcard or bare cors()
            if _CORS_WILDCARD_RE.search(line) or _CORS_EMPTY_RE.search(line):
                findings.append(
                    Finding(
                        area="security",
                        rule_id="SEC004",
                        severity="medium",
                        file=rpath,
                        line=idx,
                        message="Overly permissive CORS configuration (wildcard '*' or cors() with no origin allowlist).",
                        suggested_fix="Pass an explicit origin allowlist to cors({ origin: process.env.ALLOWED_ORIGIN }).",
                    )
                )

            # SEC005: TLS verification disabled
            if _TLS_DISABLED_RE.search(line):
                findings.append(
                    Finding(
                        area="security",
                        rule_id="SEC005",
                        severity="high",
                        file=rpath,
                        line=idx,
                        message="TLS certificate verification is disabled.",
                        suggested_fix="Remove rejectUnauthorized: false / NODE_TLS_REJECT_UNAUTHORIZED=0 and configure proper CA certs.",
                    )
                )

    return findings
