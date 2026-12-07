"""Authentication and authorization detector for vibe-guard (AUTH001-AUTH005)."""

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

_ROUTE_RE = re.compile(
    r"\b(?:app|router)\.(get|post|put|patch|delete)\s*\(\s*(['\"`])([^'\"`]+)\2\s*,(.*)"
)
_GLOBAL_AUTH_USE_RE = re.compile(
    r"\b(?:app|router)\.use\s*\([^)]*\b(?:auth\w*|authenticate\w*|requireAuth|protect|verifyToken|isAuthenticated|jwt\w*|guard)\b",
    re.IGNORECASE,
)
_AUTH_MW_RE = re.compile(
    r"\b(?:auth\w*|authenticate\w*|requireAuth|protect|verifyToken|isAuthenticated|checkAuth|jwtAuth|guard)\b",
    re.IGNORECASE,
)
_PUBLIC_PATH_RE = re.compile(
    r"(?:^|/)(?:login|register|signup|health|healthz|ready|public|static)(?:/|$)",
    re.IGNORECASE,
)

_ID_PARAM_RE = re.compile(r":\w*id\b", re.IGNORECASE)
_DB_FETCH_RE = re.compile(
    r"\b(?:findById|findByPk|findOne|findUnique|findFirst|getById)\b|\.(?:query|execute)\s*\("
)
_OWNERSHIP_RE = re.compile(
    r"\b(?:req\.user\b|req\.userId\b|res\.locals\.user\b|req\.auth\b)"
)

_HASH_LIB_RE = re.compile(r"\b(?:bcrypt|bcryptjs|argon2|scrypt)\b", re.IGNORECASE)
_PLAIN_PW_CMP_RE = re.compile(
    r"\bpassword\b\s*(?:===|==|!==|!=)|(?:===|==|!==|!=)\s*\w*\.?password\b"
)
_PLAIN_PW_STORE_RE = re.compile(
    r"(?:password\s*:\s*req\.body\.password|INSERT\s+INTO\b[^;]*\bpassword\b)",
    re.IGNORECASE,
)

_JWT_SIGN_RE = re.compile(r"\bjwt\.sign\s*\(")
_JWT_LITERAL_SECRET_RE = re.compile(
    r"\bjwt\.(?:sign|verify)\s*\([^,]+,\s*(['\"`])([^'\"`\n]+)\1"
)
_JWT_SECRET_VAR_RE = re.compile(
    r"\bJWT_SECRET\s*[:=]\s*(['\"`])([^'\"`\n]+)\1"
)


def scan(root: Path) -> list[Finding]:
    """Scan JS/TS files for authentication and authorization issues."""
    findings: list[Finding] = []

    for path in iter_files(root, JS_TS_EXTS):
        if is_test_file(path):
            continue
        content = read_text_safe(path)
        if content is None:
            continue

        lines = content.splitlines()
        rpath = rel_path(path, root)
        has_hash_lib = bool(_HASH_LIB_RE.search(content))
        global_auth_active = False

        for idx, line in enumerate(lines, start=1):
            if is_comment_line(line):
                continue
            idx0 = idx - 1

            if _GLOBAL_AUTH_USE_RE.search(line):
                global_auth_active = True

            # AUTH001 & AUTH002: Express route checks
            route_match = _ROUTE_RE.search(line)
            if route_match:
                route_path = route_match.group(3)
                rest = route_match.group(4)

                # AUTH001: Missing auth middleware on non-public route
                if not _PUBLIC_PATH_RE.search(route_path) and not global_auth_active:
                    if not _AUTH_MW_RE.search(rest):
                        findings.append(
                            Finding(
                                area="auth",
                                rule_id="AUTH001",
                                severity="high",
                                file=rpath,
                                line=idx,
                                message=f"Route '{route_path}' has no authentication middleware.",
                                suggested_fix="Add auth middleware (e.g., requireAuth) before the route handler.",
                            )
                        )

                # AUTH002: :id param fetched without ownership check
                if _ID_PARAM_RE.search(route_path):
                    handler_block = "\n".join(lines[idx0 : min(len(lines), idx0 + 25)])
                    if _DB_FETCH_RE.search(handler_block) and not _OWNERSHIP_RE.search(handler_block):
                        findings.append(
                            Finding(
                                area="auth",
                                rule_id="AUTH002",
                                severity="high",
                                file=rpath,
                                line=idx,
                                message=f"Route '{route_path}' fetches by ID without checking ownership against req.user/req.userId.",
                                suggested_fix="Verify resource.userId === req.user.id (or filter query by req.user.id) before returning data.",
                            )
                        )

            # AUTH003: Plaintext password comparison or storage
            if not has_hash_lib and (
                _PLAIN_PW_CMP_RE.search(line) or _PLAIN_PW_STORE_RE.search(line)
            ):
                findings.append(
                    Finding(
                        area="auth",
                        rule_id="AUTH003",
                        severity="high",
                        file=rpath,
                        line=idx,
                        message="Password stored or compared in plain text (no bcrypt/argon2/scrypt in file).",
                        suggested_fix="Hash passwords with bcrypt/argon2 before storing and use bcrypt.compare() to verify.",
                    )
                )

            # AUTH004: jwt.sign without expiresIn
            if _JWT_SIGN_RE.search(line):
                jwt_window = "\n".join(lines[idx0 : min(len(lines), idx0 + 6)])
                if "expiresIn" not in jwt_window:
                    findings.append(
                        Finding(
                            area="auth",
                            rule_id="AUTH004",
                            severity="medium",
                            file=rpath,
                            line=idx,
                            message="jwt.sign() called without an expiresIn option.",
                            suggested_fix="Pass { expiresIn: '15m' } (or appropriate TTL) as the options argument to jwt.sign().",
                        )
                    )

            # AUTH005: Hardcoded JWT secret
            if "process.env" not in line and (
                _JWT_LITERAL_SECRET_RE.search(line) or _JWT_SECRET_VAR_RE.search(line)
            ):
                findings.append(
                    Finding(
                        area="auth",
                        rule_id="AUTH005",
                        severity="high",
                        file=rpath,
                        line=idx,
                        message="Hardcoded JWT secret detected.",
                        suggested_fix="Load the JWT secret from process.env.JWT_SECRET and fail startup if undefined.",
                    )
                )

    return findings
