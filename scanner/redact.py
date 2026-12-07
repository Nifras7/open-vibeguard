"""Credential redaction utilities for vibe-guard."""

import re

_AWS_KEY_RE = re.compile(r"\b(AKIA)[0-9A-Z]{16}\b")
_SK_KEY_RE = re.compile(r"\b(sk-(?:live|test|proj|ant-)?)[A-Za-z0-9_-]{8,}\b")
_GH_TOKEN_RE = re.compile(r"\b(gh[pousr]_)[A-Za-z0-9]{12,}\b")
_SLACK_TOKEN_RE = re.compile(r"\b(xox[baprs]-)[A-Za-z0-9-]{10,}\b")
_BEARER_RE = re.compile(r"\b(Bearer\s+)[A-Za-z0-9._-]{12,}\b", re.IGNORECASE)
_ASSIGNED_SECRET_RE = re.compile(
    r"((?:key|secret|token|password|passwd|api_key|apikey|auth_token|jwt_secret)[\w$]*\s*[:=]\s*['\"`])"
    r"([^'\"`\n]{6,})(['\"`])",
    re.IGNORECASE,
)


def redact_text(text: str) -> str:
    """Redact potential credential values from messages, snippets, and diagnostics."""
    result = _AWS_KEY_RE.sub(r"\1****************", text)
    result = _SK_KEY_RE.sub(r"\1***REDACTED***", result)
    result = _GH_TOKEN_RE.sub(r"\1***REDACTED***", result)
    result = _SLACK_TOKEN_RE.sub(r"\1***REDACTED***", result)
    result = _BEARER_RE.sub(r"\1***REDACTED***", result)
    result = _ASSIGNED_SECRET_RE.sub(r"\1***REDACTED***\3", result)
    return result
