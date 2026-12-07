"""Core data models for vibe-guard."""

from dataclasses import asdict, dataclass
from typing import Literal

from scanner.redact import redact_text

Severity = Literal["low", "medium", "high"]

SEVERITY_RANK: dict[str, int] = {
    "high": 0,
    "medium": 1,
    "low": 2,
}


@dataclass(frozen=True)
class Finding:
    """Represents a single detected issue in a scanned project."""

    area: str
    rule_id: str
    severity: Severity
    file: str
    line: int
    message: str
    suggested_fix: str
    heuristic: bool = True

    def redacted(self) -> "Finding":
        """Return a copy with potential credentials redacted from text fields."""
        return Finding(
            area=self.area,
            rule_id=self.rule_id,
            severity=self.severity,
            file=self.file,
            line=self.line,
            message=redact_text(self.message),
            suggested_fix=redact_text(self.suggested_fix),
            heuristic=self.heuristic,
        )

    def to_dict(self, title: str | None = None, remediation: str | None = None) -> dict[str, str | int | bool]:
        """Serialize finding to a JSON-compatible dictionary."""
        clean = self.redacted()
        data: dict[str, str | int | bool] = asdict(clean)
        data["title"] = title or clean.message
        data["remediation"] = redact_text(remediation) if remediation else clean.suggested_fix
        return data
