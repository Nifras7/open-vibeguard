"""API usage detector for vibe-guard (API001-API006)."""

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

_FETCH_CALL_RE = re.compile(r"\bfetch\s*\(")
_AXIOS_CALL_RE = re.compile(r"\baxios(?:\.(?:get|post|put|patch|delete|request))?\s*\(")
_AXIOS_CREATE_RE = re.compile(r"\baxios\.create\s*\(")

_REACT_IMPORT_RE = re.compile(r"""from\s+['"]react['"]|require\(\s*['"]react['"]\s*\)""")
_JSX_RE = re.compile(r"<[A-Z][A-Za-z0-9]*[\s/>]|return\s*\(\s*<")

_LOOP_RE = re.compile(r"\b(?:for|while)\s*\(|\.(?:map|forEach)\s*\(")
_USE_EFFECT_RE = re.compile(r"\buseEffect\s*\(")
_RETRY_RE = re.compile(r"\b(?:retry|retries|backoff|exponential|attempt|p-retry|axios-retry)\b", re.IGNORECASE)


def _is_react_component_file(path: Path, content: str) -> bool:
    if path.suffix.lower() in {".jsx", ".tsx"}:
        return True
    return bool(_REACT_IMPORT_RE.search(content) and _JSX_RE.search(content))


def _has_try_catch(lines: list[str], idx0: int) -> bool:
    start = max(0, idx0 - 20)
    end = min(len(lines), idx0 + 20)
    before = "\n".join(lines[start : idx0 + 1])
    after = "\n".join(lines[idx0:end])
    if re.search(r"\btry\s*\{", before) and re.search(r"\bcatch\s*\(", after):
        return True
    short_after = "\n".join(lines[idx0 : min(len(lines), idx0 + 6)])
    return bool(re.search(r"\.catch\s*\(", short_after))


def _has_loop_context(lines: list[str], idx0: int) -> bool:
    line = lines[idx0]
    if _LOOP_RE.search(line):
        return True
    start = max(0, idx0 - 6)
    for j in range(idx0 - 1, start - 1, -1):
        prev = lines[j]
        if _LOOP_RE.search(prev):
            # Ensure we haven't already closed the loop block before idx0
            between = "\n".join(lines[j : idx0 + 1])
            if between.count("{") > between.count("}") or "=>" in prev:
                return True
    return False


def _extract_paren_block(lines: list[str], start_idx: int) -> str:
    """Extract text from start_idx until the matching closing parenthesis."""
    buf: list[str] = []
    depth = 0
    started = False
    for line in lines[start_idx : min(len(lines), start_idx + 40)]:
        buf.append(line)
        for ch in line:
            if ch == "(":
                depth += 1
                started = True
            elif ch == ")":
                depth -= 1
                if started and depth <= 0:
                    return "\n".join(buf)
    return "\n".join(buf)


def scan(root: Path) -> list[Finding]:
    """Scan JS/TS files for API usage anti-patterns."""
    findings: list[Finding] = []

    for path in iter_files(root, JS_TS_EXTS):
        if is_test_file(path):
            continue
        content = read_text_safe(path)
        if content is None:
            continue

        lines = content.splitlines()
        rpath = rel_path(path, root)
        is_react = _is_react_component_file(path, content)
        has_axios_create_timeout = bool(
            _AXIOS_CREATE_RE.search(content) and "timeout" in content
        )
        has_retry_in_file = bool(_RETRY_RE.search(content))

        first_api_line: int | None = None

        for idx, line in enumerate(lines, start=1):
            if is_comment_line(line):
                continue
            idx0 = idx - 1

            # API005: useEffect calling an API with no dependency array
            if _USE_EFFECT_RE.search(line):
                block = _extract_paren_block(lines, idx0)
                if _FETCH_CALL_RE.search(block) or _AXIOS_CALL_RE.search(block):
                    # Check for dependency array argument: `, [` near the end of useEffect(...)
                    if not re.search(r",\s*\[[^\]]*\]\s*\)\s*;?\s*$", block, re.DOTALL):
                        findings.append(
                            Finding(
                                area="api_calls",
                                rule_id="API005",
                                severity="high",
                                file=rpath,
                                line=idx,
                                message="useEffect performs an API call without a dependency array (risks infinite request loop).",
                                suggested_fix="Add a dependency array as the second argument to useEffect (e.g., useEffect(() => { ... }, [])).",
                            )
                        )

            is_fetch = bool(_FETCH_CALL_RE.search(line))
            is_axios = bool(_AXIOS_CALL_RE.search(line)) and not _AXIOS_CREATE_RE.search(line)
            if not (is_fetch or is_axios):
                continue

            if first_api_line is None:
                first_api_line = idx

            # API001: fetch/axios directly inside a React component file
            if is_react:
                findings.append(
                    Finding(
                        area="api_calls",
                        rule_id="API001",
                        severity="medium",
                        file=rpath,
                        line=idx,
                        message="Direct fetch/axios call inside a React component file.",
                        suggested_fix="Move the API call into a dedicated service/API module or custom hook.",
                    )
                )

            # API002: no timeout
            window = "\n".join(lines[max(0, idx0 - 6) : min(len(lines), idx0 + 7)])
            if is_fetch:
                has_timeout = bool(
                    re.search(r"\b(?:AbortController|AbortSignal\.timeout|signal)\b", window)
                )
                if not has_timeout:
                    findings.append(
                        Finding(
                            area="api_calls",
                            rule_id="API002",
                            severity="medium",
                            file=rpath,
                            line=idx,
                            message="fetch() call has no AbortController/signal timeout.",
                            suggested_fix="Pass an AbortSignal timeout (e.g., signal: AbortSignal.timeout(5000)) to fetch().",
                        )
                    )
            elif is_axios and not has_axios_create_timeout:
                if "timeout" not in window:
                    findings.append(
                        Finding(
                            area="api_calls",
                            rule_id="API002",
                            severity="medium",
                            file=rpath,
                            line=idx,
                            message="axios call has no timeout configured.",
                            suggested_fix="Add a timeout option (e.g., { timeout: 5000 }) or configure it on axios.create().",
                        )
                    )

            # API003: no error handling
            if not _has_try_catch(lines, idx0):
                findings.append(
                    Finding(
                        area="api_calls",
                        rule_id="API003",
                        severity="medium",
                        file=rpath,
                        line=idx,
                        message="External API call has no try/catch or .catch() error handling.",
                        suggested_fix="Wrap the call in try/catch (and check response.ok for fetch) or chain .catch().",
                    )
                )

            # API004: call inside a loop
            if _has_loop_context(lines, idx0):
                findings.append(
                    Finding(
                        area="api_calls",
                        rule_id="API004",
                        severity="medium",
                        file=rpath,
                        line=idx,
                        message="External API call executed inside a loop (risks N+1 requests and rate limits).",
                        suggested_fix="Batch the request on the backend or use bounded concurrency outside a sequential loop.",
                    )
                )

        # API006: no retry/backoff logic anywhere in the file
        if first_api_line is not None and not has_retry_in_file:
            findings.append(
                Finding(
                    area="api_calls",
                    rule_id="API006",
                    severity="low",
                    file=rpath,
                    line=first_api_line,
                    message="File performs external API calls with no retry or backoff logic.",
                    suggested_fix="Add bounded retry with exponential backoff for transient 5xx/network errors.",
                )
            )

    return findings
