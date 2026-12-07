"""Project configuration loader and validator for vibeguard.toml."""

from dataclasses import dataclass, field
from pathlib import Path
import tomllib

from scanner.models import SEVERITY_RANK
from scanner.rules import ALL_PACKS

CONFIG_FILENAME = "vibeguard.toml"

ALLOWED_KEYS = frozenset(
    {
        "fail_on",
        "min_severity",
        "include",
        "exclude",
        "enabled_packs",
        "disabled_rules",
        "custom_rules",
    }
)

DEFAULT_CONFIG_TEMPLATE = """# VibeGuard project configuration
# Explicit CLI flags take precedence over values in this file.

fail_on = "high"          # "low" | "medium" | "high"
min_severity = "low"      # "low" | "medium" | "high"

# Optional glob patterns relative to repository root
include = []
exclude = []

# Leave empty to auto-detect applicable packs: ["repo", "js-ts", "react", "express"]
enabled_packs = []

# Rule IDs to silence (e.g. ["DES001", "API006"])
disabled_rules = []

# Explicitly enabled installed custom rule IDs (never loaded from the scanned repo)
custom_rules = []
"""


class ConfigError(ValueError):
    """Raised when vibeguard.toml contains invalid syntax or schema values."""


@dataclass(frozen=True)
class VibeGuardConfig:
    """Resolved VibeGuard configuration."""

    fail_on: str = "high"
    min_severity: str = "low"
    include: tuple[str, ...] = field(default_factory=tuple)
    exclude: tuple[str, ...] = field(default_factory=tuple)
    enabled_packs: tuple[str, ...] = field(default_factory=tuple)
    disabled_rules: tuple[str, ...] = field(default_factory=tuple)
    custom_rules: tuple[str, ...] = field(default_factory=tuple)


def _validate_str_list(data: dict, key: str) -> tuple[str, ...]:
    if key not in data:
        return ()
    val = data[key]
    if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
        raise ConfigError(
            f"Invalid {CONFIG_FILENAME}: '{key}' must be a list of strings."
        )
    return tuple(val)


def load_config(root: Path) -> VibeGuardConfig:
    """Load and validate vibeguard.toml from root if present, else return defaults."""
    config_path = root / CONFIG_FILENAME
    if not config_path.is_file():
        return VibeGuardConfig()

    try:
        raw_bytes = config_path.read_bytes()
        data = tomllib.loads(raw_bytes.decode("utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Invalid TOML in {CONFIG_FILENAME}: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"Could not read {CONFIG_FILENAME}: {exc}") from exc

    unknown = set(data.keys()) - ALLOWED_KEYS
    if unknown:
        allowed = ", ".join(sorted(ALLOWED_KEYS))
        bad = ", ".join(sorted(unknown))
        raise ConfigError(
            f"Invalid {CONFIG_FILENAME}: unknown key(s) {bad}. Allowed keys: {allowed}."
        )

    fail_on = data.get("fail_on", "high")
    if fail_on not in SEVERITY_RANK:
        raise ConfigError(
            f"Invalid {CONFIG_FILENAME}: 'fail_on' must be one of low, medium, high (got {fail_on!r})."
        )

    min_severity = data.get("min_severity", "low")
    if min_severity not in SEVERITY_RANK:
        raise ConfigError(
            f"Invalid {CONFIG_FILENAME}: 'min_severity' must be one of low, medium, high (got {min_severity!r})."
        )

    enabled_packs = _validate_str_list(data, "enabled_packs")
    invalid_packs = set(enabled_packs) - set(ALL_PACKS)
    if invalid_packs:
        raise ConfigError(
            f"Invalid {CONFIG_FILENAME}: unknown pack(s) {', '.join(sorted(invalid_packs))}. "
            f"Allowed packs: {', '.join(ALL_PACKS)}."
        )

    return VibeGuardConfig(
        fail_on=fail_on,
        min_severity=min_severity,
        include=_validate_str_list(data, "include"),
        exclude=_validate_str_list(data, "exclude"),
        enabled_packs=enabled_packs,
        disabled_rules=_validate_str_list(data, "disabled_rules"),
        custom_rules=_validate_str_list(data, "custom_rules"),
    )
