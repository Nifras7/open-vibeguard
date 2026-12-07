"""Stack and pack detection for vibe-guard."""

from dataclasses import dataclass
import json
from pathlib import Path
import re

from scanner.walker import JS_TS_EXTS, iter_files, read_text_safe

_REACT_DEP_RE = re.compile(r"""from\s+['"]react['"]|require\(\s*['"]react['"]\s*\)""")
_EXPRESS_DEP_RE = re.compile(
    r"""from\s+['"]express['"]|require\(\s*['"]express['"]\s*\)|\b(?:app|router)\.(?:get|post|put|patch|delete)\s*\("""
)


@dataclass(frozen=True)
class CoverageInfo:
    """Summary of detected stacks, active rule packs, and skipped packs."""

    detected_stacks: list[str]
    active_packs: list[str]
    skipped_packs: list[dict[str, str]]
    disabled_rules: list[str]


def detect_stacks(root: Path) -> dict[str, bool]:
    """Detect which supported stacks are present in root."""
    js_files = iter_files(root, JS_TS_EXTS)
    pkg_files = [p for p in iter_files(root, {".json"}) if p.name == "package.json"]

    has_js_ts = bool(js_files or pkg_files)
    has_react = any(p.suffix.lower() in {".jsx", ".tsx"} for p in js_files)
    has_express = False

    for pkg in pkg_files:
        raw = read_text_safe(pkg)
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(data, dict):
            continue
        deps: dict = {}
        for key in ("dependencies", "devDependencies", "peerDependencies"):
            section = data.get(key)
            if isinstance(section, dict):
                deps.update(section)
        if "react" in deps or "react-dom" in deps or "next" in deps:
            has_react = True
        if "express" in deps:
            has_express = True

    if not (has_react and has_express):
        for path in js_files:
            content = read_text_safe(path)
            if not content:
                continue
            if not has_react and _REACT_DEP_RE.search(content):
                has_react = True
            if not has_express and _EXPRESS_DEP_RE.search(content):
                has_express = True
            if has_react and has_express:
                break

    return {
        "repo": True,
        "js-ts": has_js_ts,
        "react": has_react,
        "express": has_express,
    }


def resolve_coverage(
    root: Path,
    enabled_packs: list[str] | tuple[str, ...] = (),
    disabled_rules: list[str] | tuple[str, ...] = (),
) -> CoverageInfo:
    """Determine active and skipped packs with explicit reasons."""
    detected = detect_stacks(root)
    detected_stacks = [name for name, present in detected.items() if present]

    pack_reasons = {
        "js-ts": "No JavaScript/TypeScript files or package.json detected",
        "react": "No React dependencies or JSX/TSX files detected",
        "express": "No Express dependencies or route definitions detected",
    }

    enabled_set = set(enabled_packs)
    active_packs: list[str] = []
    skipped_packs: list[dict[str, str]] = []

    for pack in ("repo", "js-ts", "react", "express"):
        if enabled_set and pack not in enabled_set:
            skipped_packs.append({"pack": pack, "reason": "Excluded by configuration (enabled_packs)"})
            continue
        if detected[pack]:
            active_packs.append(pack)
        else:
            skipped_packs.append({"pack": pack, "reason": pack_reasons[pack]})

    return CoverageInfo(
        detected_stacks=detected_stacks,
        active_packs=active_packs,
        skipped_packs=skipped_packs,
        disabled_rules=sorted(set(disabled_rules)),
    )
