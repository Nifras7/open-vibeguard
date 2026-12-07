# VibeGuard (`open-vibeguard`)

> **Release status:** v0.1.0 (`open-vibeguard` on [PyPI](https://pypi.org/project/open-vibeguard/), CLI command `vibe-guard`).

VibeGuard is a local-first, read-only Python 3.11+ CLI that checks code quality, defensive security, auth, API usage, and test coverage signals in AI-assisted projects. It provides a deterministic, versioned JSON report (`schema_version: "0.1"`) shared across coding agents (Codex, Claude Code, Antigravity), local developers, and CI pipelines.

## Five-Minute Quickstart

### Install locally (before PyPI publication)

```bash
pip install -e .
```

Or build and install the wheel:

```bash
python -m build
pip install dist/open_vibeguard-0.1.0-py3-none-any.whl
```

### Install from PyPI (available after the first successful upload)

```bash
pipx install open-vibeguard
vibe-guard --help
vibe-guard scan .
```

### Run your first scan

```bash
# 1. Create a default vibeguard.toml (safe & idempotent)
vibe-guard init .

# 2. Scan the current repository
vibe-guard scan .

# 3. Emit agent-ready JSON to stdout
vibe-guard scan . --format json --stdout
```

## Supported Stacks & Coverage Reporting

VibeGuard detects applicable stacks from manifests (`package.json`) and source files, and reports **active packs** alongside **skipped packs** and reasons in every report:

| Pack | Trigger Signals | Included Rules |
| --- | --- | --- |
| `repo` | Always active on any repository | `SEC006` |
| `js-ts` | `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, or `package.json` | `SEC001`–`SEC005`, `API002`–`API004`, `API006`, `TEST001`–`TEST003`, `DES001` |
| `react` | `react`/`react-dom`/`next` in `package.json`, `.jsx`/`.tsx` files, or React imports | `API001`, `API005` |
| `express` | `express` in `package.json`, Express imports, or `app`/`router` route definitions | `AUTH001`–`AUTH005`, `DES002`, `DES003` |

In mixed or non-JS repositories, unrelated stack packs are automatically skipped and listed under `coverage.skipped_packs` with an explanation.

## CLI Commands

- `vibe-guard --version` — Print the installed version.
- `vibe-guard scan [path]` (default `.`)
  - `--format md|json|both` (default: `md`)
  - `--out DIR` (default: `.`)
  - `--stdout` — Write the single `md` or `json` report to stdout (diagnostics go to stderr)
  - `--min-severity low|medium|high` — Filter reported findings
  - `--fail-on low|medium|high` — Exit `1` if any finding meets or exceeds this severity (default: `high`)
  - `--custom-rule RULE_ID` — Enable an installed custom rule by ID (repeatable)
- `vibe-guard init [path]` — Create `vibeguard.toml` if absent (never overwrites an existing file).
- `vibe-guard review [path]` (default `.`) — Compare the current working tree (staged, unstaged, and eligible untracked files) against the merge base with `--base <git-ref>` (default: `main`).
  - `--base REF` — Branch, tag, or commit SHA (default: `main`)
  - `--format md|json|both` (default: `md`)
  - `--out DIR` (default: `.`, writes `vibe-guard-review.md` / `vibe-guard-review.json`)
  - `--stdout` — Write the single `md` or `json` review report to stdout
  - `--min-severity low|medium|high` — Filter reported findings
  - `--fail-on low|medium|high` — Exit `1` only if any **new** finding meets or exceeds this severity (overrides `vibeguard.toml`; default: `high`)
- `vibe-guard list-rules [--pack PACK] [--format text|json]` — List all registered rules.
- `vibe-guard agent-guide <codex|claude|antigravity|generic>` — Print copy-ready agent instructions (print-only).

### Exit Codes

- `0`: Gate passed (no findings—or for `review`, no **new** findings—at or above `--fail-on`).
- `1`: Gate failed (findings—or for `review`, **new** findings—at or above `--fail-on`).
- `2`: Configuration error (`vibeguard.toml`), missing git ref / shallow history without merge base, or invalid CLI usage.

## Configuration (`vibeguard.toml`)

Explicit CLI flags override `vibeguard.toml`, which overrides built-in defaults:

```toml
fail_on = "high"          # "low" | "medium" | "high"
min_severity = "low"      # "low" | "medium" | "high"
include = []              # e.g. ["src/**", "server/**"]
exclude = []              # e.g. ["legacy/**"]
enabled_packs = []        # empty = auto-detect; or ["repo", "js-ts", "react", "express"]
disabled_rules = []       # e.g. ["DES001", "API006"]
custom_rules = []         # installed custom rule IDs, e.g. ["CUSTOM001"]
```

## Coding Agent Integration

Print copy-ready instructions for your tool:

- **Codex:** `vibe-guard agent-guide codex` → paste into `AGENTS.md`
- **Claude Code:** `vibe-guard agent-guide claude` → paste into `CLAUDE.md`
- **Antigravity:** `vibe-guard agent-guide antigravity` → paste into workspace/custom instructions
- **Generic:** `vibe-guard agent-guide generic` → paste into any terminal-capable agent prompt

All presets use the same command (`vibe-guard scan . --format json --stdout`) and ask the agent to confirm heuristic findings against source before editing.

### Copy-Ready Changed-Code Review Snippet (Codex / Claude Code / Antigravity)

Paste this into `AGENTS.md`, `CLAUDE.md`, or your agent's workspace instructions to gate changes against `main`:

```markdown
## Changed-Code Review (VibeGuard)

After editing code, run:

    vibe-guard review . --base main --format json --stdout

1. Inspect all `"status": "new"` findings and confirm each one against the source code.
2. Fix confirmed issues within the requested scope.
3. Rerun `vibe-guard review . --base main --format json --stdout` and the project's relevant tests.
4. Summarize any remaining findings and distinguish verified issues from heuristic signals (`"heuristic": true`).
```

## Reproducible Green → Red → Green Demo

Run this in any disposable Git repository to see an existing high-severity backlog pass, a newly introduced `API005` finding fail, and a focused fix restore a passing gate:

```bash
mkdir vibeguard-demo && cd vibeguard-demo
git init -b main

# 1. GREEN (baseline commit with one existing high-severity finding: SEC002)
cat > app.js << 'EOF'
export function calc(x) { return eval(x); }
EOF
cat > app.test.js << 'EOF'
test("handles error", () => { expect(() => { throw new Error("bad"); }).toThrow(); });
EOF
git add app.js app.test.js && git commit -m "Baseline with existing SEC002"

# Review against main at threshold high -> PASS (exit 0, 1 existing, 0 new)
vibe-guard review . --base main --fail-on high

# 2. RED (introduce a new React API005 finding in a feature branch)
git checkout -b feat/dashboard
cat > Dashboard.jsx << 'EOF'
import React, { useEffect } from "react";
export function Dashboard() {
  useEffect(() => {
    fetch("/api/orders");
  });
  return <div />;
}
EOF
cat > Dashboard.test.jsx << 'EOF'
test("handles error", () => { expect("error").toBe("error"); });
EOF

# Review against main -> FAIL (exit 1, API005 reported as NEW with remediation & verification)
vibe-guard review . --base main --fail-on high

# 3. GREEN (fix API005 by adding dependency array [])
cat > Dashboard.jsx << 'EOF'
import React, { useEffect } from "react";
export function Dashboard() {
  useEffect(() => {
    fetch("/api/orders");
  }, []);
  return <div />;
}
EOF

# Rerun review -> PASS (exit 0, 0 new, original SEC002 backlog still visible)
vibe-guard review . --base main --fail-on high
```

## Interpreting Heuristic Findings

Every built-in finding is marked `"heuristic": true` in JSON and `[heuristic]` in Markdown. VibeGuard uses regex and line-based static inspection (no AST or runtime execution), so findings are **signals to verify against the source**, not guaranteed proofs. Potential credential values are automatically redacted in finding text and diagnostics.

## Example Scan Output

```text
vibe-guard scan: samples\bad-app
Active packs: repo, js-ts, react, express
Score: 0/100 | Total: 38 (high: 20, medium: 14, low: 4)
------------------------------------------------------------
AREA             HIGH    MED    LOW   TOTAL
------------------------------------------------------------
api_calls           1      7      1       9
auth               14      1      0      15
design              0      1      2       3
security            5      2      0       7
testing             0      3      1       4
------------------------------------------------------------
```

## CI Gate (Copy-Paste for Consumer Repos)

```yaml
name: VibeGuard Check
on: [pull_request]
jobs:
  vibeguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - run: pip install open-vibeguard
      - run: vibe-guard scan . --fail-on high
```

## Custom Rule Authoring

Custom rules must be **installed as a Python package** registering a `vibeguard.rules` entry point and **explicitly enabled** via `custom_rules` in `vibeguard.toml` or `--custom-rule`. Scanning a repository never imports `.py` files from the scanned target or installs dependencies automatically.

See [examples/custom_rule_example/](examples/custom_rule_example/) for a complete minimal package using `CustomRule`.

## Rules Reference (23 Built-in Rules)

- **Security (`SEC001`–`SEC006`):** Hardcoded secrets, `eval`/`new Function`, SQL string concatenation/interpolation, wildcard/bare CORS, disabled TLS verification, unignored `.env`
- **API Usage (`API001`–`API006`):** Direct `fetch`/`axios` in React components, missing timeout, missing error handling, calls inside loops, `useEffect` without dependency array, missing retry/backoff
- **Auth (`AUTH001`–`AUTH005`):** Missing route auth middleware, `:id` routes missing ownership check, plaintext passwords, `jwt.sign` without `expiresIn`, hardcoded JWT secret
- **Testing (`TEST001`–`TEST003`):** Source file missing test file, test file missing failure/edge assertions, missing `"test"` script in `package.json`
- **Design (`DES001`–`DES003`):** File > 300 lines, DB queries in route file without service/repository layer, > 10 routes in one file

Run `vibe-guard list-rules` for full metadata and remediation guidance.

## Limitations

- Regex and line-based heuristics only (no JS/TS AST or cross-file taint tracking).
- Non-standard auth middleware or repository layer names may cause false positives on `AUTH001` / `DES002`.
- `TEST001` matches tests by filename stem (`foo.js` -> `foo.test.js`).
- **Changed-code review matching:** `vibe-guard review` pairs baseline and working-tree findings by `(rule_id, canonical_path, line_snippet)` with a `(rule_id, canonical_path)` fallback. If a line is substantially rewritten *and* its file is renamed without Git rename detection (`git diff -M`), an existing finding may be classified as `resolved` + `new`. Shallow clones without the merge base cannot be reviewed until history is fetched (`fetch-depth: 0`).

## Releasing to PyPI (Maintainer Guide)

Publishing uses GitHub Actions Trusted Publishing via [.github/workflows/publish.yml](.github/workflows/publish.yml) with no long-lived PyPI API tokens.

1. **Create the pending PyPI Trusted Publisher** on PyPI (`Account -> Publishing -> Add a new pending publisher`):
   - **PyPI project name:** `open-vibeguard`
   - **GitHub owner:** `Nifras7`
   - **GitHub repository:** `vibeguard`
   - **Workflow filename:** `publish.yml`
   - **GitHub environment:** `pypi`
2. **Create the matching GitHub environment:** In GitHub (`Settings -> Environments -> New environment`), create an environment named `pypi` (optionally add required reviewers).
3. **Publish release `v0.1.0`:** After CI checks pass on `main`, create and publish GitHub Release `v0.1.0` (matching `version = "0.1.0"` in `pyproject.toml`).
4. **Verify upload & public install:** Confirm the `build` and `publish` jobs succeed in GitHub Actions, then smoke-test in a clean shell:
   ```bash
   pipx install open-vibeguard
   vibe-guard --help
   vibe-guard scan .
   ```
   Project URL: https://pypi.org/project/open-vibeguard/

## License

Licensed under the [Apache License 2.0](LICENSE).
