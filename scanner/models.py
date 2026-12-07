"""Core data models for vibe-guard."""

from dataclasses import asdict, dataclass
from typing import Literal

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

    def to_dict(self) -> dict[str, str | int]:
        """Serialize finding to a JSON-compatible dictionary."""
        return asdict(self)
