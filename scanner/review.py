"""Changed-code review engine comparing merge-base snapshot against working tree."""

from dataclasses import dataclass
import io
from pathlib import Path
import subprocess
import tarfile
import tempfile

from scanner.config import VibeGuardConfig
from scanner.detectors import run_scan
from scanner.models import SEVERITY_RANK, Finding
from scanner.redact import redact_text
from scanner.stacks import CoverageInfo
from scanner.walker import read_text_safe


class ReviewError(RuntimeError):
    """Raised when git history, merge-base resolution, or baseline extraction fails."""


@dataclass(frozen=True)
class ReviewFinding:
    """A finding classified as new, existing, or resolved in a changed-code review."""

    status: str  # "new" | "existing" | "resolved"
    finding: Finding


@dataclass(frozen=True)
class ReviewResult:
    """Complete result of a changed-code review."""

    target: str
    base_ref: str
    merge_base: str
    fail_on: str
    gate_passed: bool
    coverage: CoverageInfo
    findings: list[ReviewFinding]


def _run_git(cwd: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["git", "-C", str(cwd), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as exc:
        raise ReviewError(f"Failed to invoke git: {exc}") from exc


def resolve_git_context(target: Path, base_ref: str) -> tuple[Path, str]:
    """Return (git_root, merge_base_sha) or raise ReviewError with actionable message."""
    root_proc = _run_git(target, ["rev-parse", "--show-toplevel"])
    if root_proc.returncode != 0:
        raise ReviewError(
            f"Target '{target}' is not inside a git repository: {root_proc.stderr.strip()}"
        )
    git_root = Path(root_proc.stdout.strip()).resolve()

    head_proc = _run_git(git_root, ["rev-parse", "--verify", "HEAD"])
    if head_proc.returncode != 0:
        raise ReviewError("Repository has no HEAD commit yet; commit a baseline before running review.")
    head_sha = head_proc.stdout.strip()

    base_proc = _run_git(git_root, ["rev-parse", "--verify", f"{base_ref}^{{commit}}"])
    if base_proc.returncode != 0:
        raise ReviewError(
            f"Base ref '{base_ref}' could not be resolved. "
            "Pass a valid branch, tag, or commit SHA (or fetch it first)."
        )
    base_sha = base_proc.stdout.strip()

    mb_proc = _run_git(git_root, ["merge-base", head_sha, base_sha])
    if mb_proc.returncode != 0 or not mb_proc.stdout.strip():
        shallow_proc = _run_git(git_root, ["rev-parse", "--is-shallow-repository"])
        is_shallow = shallow_proc.stdout.strip().lower() == "true"
        hint = (
            " This is a shallow clone; fetch full history (e.g., `git fetch --unshallow` or `fetch-depth: 0`)."
            if is_shallow
            else ""
        )
        raise ReviewError(
            f"Could not resolve merge base between HEAD ({head_sha[:8]}) and '{base_ref}' ({base_sha[:8]}).{hint}"
        )

    return git_root, mb_proc.stdout.strip()


def _detect_renames(git_root: Path, merge_base_sha: str, target_prefix: str) -> dict[str, str]:
    """Detect git renames (old_rel -> new_rel) between merge_base_sha and working tree."""
    proc = _run_git(git_root, ["diff", "-M", "--name-status", merge_base_sha])
    if proc.returncode != 0:
        return {}

    renames: dict[str, str] = {}
    for raw_line in proc.stdout.splitlines():
        parts = raw_line.split("\t")
        if len(parts) >= 3 and parts[0].startswith("R"):
            old_p = parts[1].replace("\\", "/")
            new_p = parts[2].replace("\\", "/")
            if target_prefix:
                prefix = target_prefix.rstrip("/") + "/"
                if old_p.startswith(prefix) and new_p.startswith(prefix):
                    renames[old_p[len(prefix):]] = new_p[len(prefix):]
            else:
                renames[old_p] = new_p
    return renames


def _extract_archive(git_root: Path, commit_sha: str, dest: Path) -> None:
    """Extract git archive of commit_sha into dest without modifying the working tree."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(git_root), "archive", "--format=tar", commit_sha],
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise ReviewError(f"Failed to run git archive: {exc}") from exc

    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ReviewError(f"git archive failed for {commit_sha[:8]}: {err}")

    with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:") as tf:
        try:
            tf.extractall(dest, filter="data")
        except TypeError:
            # Fallback for Python < 3.12 if ever needed
            dest_resolved = dest.resolve()
            for member in tf.getmembers():
                member_path = (dest / member.name).resolve()
                if not str(member_path).startswith(str(dest_resolved)):
                    raise ReviewError(f"Unsafe path in git archive: {member.name}")
            tf.extractall(dest)


def _line_snippet(root: Path, rel_file: str, line_num: int) -> str:
    """Return normalized, redacted line text for stable finding matching."""
    content = read_text_safe(root / rel_file)
    if not content:
        return ""
    lines = content.splitlines()
    if 1 <= line_num <= len(lines):
        return redact_text(lines[line_num - 1].strip())
    return ""


def classify_findings(
    base_findings: list[Finding],
    current_findings: list[Finding],
    base_root: Path,
    current_root: Path,
    renames: dict[str, str],
) -> list[ReviewFinding]:
    """Classify findings into new, existing, and resolved using stable 2-pass matching."""
    base_snips = [_line_snippet(base_root, f.file, f.line) for f in base_findings]
    cur_snips = [_line_snippet(current_root, f.file, f.line) for f in current_findings]

    matched_base: set[int] = set()
    matched_cur: set[int] = set()

    # Pass 1: Match on (rule_id, canonical_file, line_snippet)
    for ci, cf in enumerate(current_findings):
        csnip = cur_snips[ci]
        if not csnip:
            continue
        best_bi: int | None = None
        best_dist = 10**9
        for bi, bf in enumerate(base_findings):
            if bi in matched_base:
                continue
            canon_file = renames.get(bf.file, bf.file)
            if bf.rule_id == cf.rule_id and canon_file == cf.file and base_snips[bi] == csnip:
                dist = abs(bf.line - cf.line)
                if dist < best_dist:
                    best_dist = dist
                    best_bi = bi
        if best_bi is not None:
            matched_base.add(best_bi)
            matched_cur.add(ci)

    # Pass 2: Fallback match on (rule_id, canonical_file) for edited/file-level rules
    for ci, cf in enumerate(current_findings):
        if ci in matched_cur:
            continue
        best_bi = None
        best_dist = 10**9
        for bi, bf in enumerate(base_findings):
            if bi in matched_base:
                continue
            canon_file = renames.get(bf.file, bf.file)
            if bf.rule_id == cf.rule_id and canon_file == cf.file:
                dist = abs(bf.line - cf.line)
                if dist < best_dist:
                    best_dist = dist
                    best_bi = bi
        if best_bi is not None:
            matched_base.add(best_bi)
            matched_cur.add(ci)

    results: list[ReviewFinding] = []
    for ci, cf in enumerate(current_findings):
        status = "existing" if ci in matched_cur else "new"
        results.append(ReviewFinding(status=status, finding=cf))

    for bi, bf in enumerate(base_findings):
        if bi not in matched_base:
            results.append(ReviewFinding(status="resolved", finding=bf))

    return results


def run_review(
    target: Path,
    base_ref: str = "main",
    config: VibeGuardConfig | None = None,
    fail_on: str | None = None,
    min_severity: str | None = None,
    extra_custom_rules: list[str] | tuple[str, ...] = (),
) -> ReviewResult:
    """Run a non-mutating changed-code review against the merge base with base_ref."""
    cfg = config or VibeGuardConfig()
    effective_fail_on = fail_on or cfg.fail_on
    effective_min_sev = min_severity or cfg.min_severity

    git_root, merge_base_sha = resolve_git_context(target, base_ref)
    target_resolved = target.resolve()
    try:
        target_rel = target_resolved.relative_to(git_root).as_posix()
        if target_rel == ".":
            target_rel = ""
    except ValueError as exc:
        raise ReviewError(f"Target '{target}' is outside git root '{git_root}'.") from exc

    renames = _detect_renames(git_root, merge_base_sha, target_rel)

    current_findings, coverage = run_scan(
        target_resolved,
        config=cfg,
        extra_custom_rules=extra_custom_rules,
    )

    with tempfile.TemporaryDirectory(prefix="vibeguard-base-") as tmp_str:
        tmp_root = Path(tmp_str)
        _extract_archive(git_root, merge_base_sha, tmp_root)
        base_scan_root = tmp_root / target_rel if target_rel else tmp_root
        if base_scan_root.exists():
            base_findings, _ = run_scan(
                base_scan_root,
                config=cfg,
                extra_custom_rules=extra_custom_rules,
            )
        else:
            base_findings = []

        classified = classify_findings(
            base_findings=base_findings,
            current_findings=current_findings,
            base_root=base_scan_root,
            current_root=target_resolved,
            renames=renames,
        )

    min_rank = SEVERITY_RANK[effective_min_sev]
    filtered = [
        rf for rf in classified if SEVERITY_RANK.get(rf.finding.severity, 99) <= min_rank
    ]

    fail_rank = SEVERITY_RANK[effective_fail_on]
    has_blocking_new = any(
        rf.status == "new" and SEVERITY_RANK.get(rf.finding.severity, 99) <= fail_rank
        for rf in filtered
    )

    return ReviewResult(
        target=str(target),
        base_ref=base_ref,
        merge_base=merge_base_sha,
        fail_on=effective_fail_on,
        gate_passed=not has_blocking_new,
        coverage=coverage,
        findings=filtered,
    )
