# VibeGuard

**Review AI-assisted code changes before they merge.**

[![PyPI](https://img.shields.io/pypi/v/open-vibeguard)](https://pypi.org/project/open-vibeguard/)
[![Python](https://img.shields.io/pypi/pyversions/open-vibeguard)](https://pypi.org/project/open-vibeguard/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](https://github.com/Nifras7/vibeguard/blob/main/LICENSE)

VibeGuard is a local-first CLI that flags code quality, security, and testing issues. Scan a repository for an overview, or review a change against a Git baseline and fail CI when it introduces a finding above your chosen severity threshold. Built-in coverage focuses on JavaScript, TypeScript, React, and Express.

[Quickstart](#quickstart) · [Coding agents](#coding-agents) · [GitHub Actions](#github-actions) · [Command reference](#command-reference)

## Quickstart

Requires Python 3.11+. Changed-code review also requires Git and access to the base ref.

```bash
pipx install open-vibeguard
vibe-guard scan . --stdout
vibe-guard review . --base main --fail-on high --stdout
```

Run the scan and review from the project you want to check. Use your target branch, tag, or commit SHA in place of `main` when needed. Run `vibe-guard init .` to create a project config.

### How the review gate behaves

| Change under review | Exit code at `--fail-on high` |
| --- | --- |
| An existing high-severity finding is still present | `0` |
| The change introduces a high-severity finding | `1` |
| You fix the new finding while the existing one remains | `0` |

[Try the reproducible demo](#reproducible-demo). Findings are based on static heuristics and should be checked against the source.

## Coding agents

| Tool | Generate instructions | Where to paste them |
| --- | --- | --- |
| Codex | `vibe-guard agent-guide codex` | `AGENTS.md` |
| Claude Code | `vibe-guard agent-guide claude` | `CLAUDE.md` |
| Antigravity | `vibe-guard agent-guide antigravity` | Workspace instructions |
| Other terminal-capable agents | `vibe-guard agent-guide generic` | Agent prompt or project instructions |

For a review loop, ask your agent to run the command below, verify new findings against the source, fix confirmed issues within scope, and rerun the review and relevant tests.

```bash
vibe-guard review . --base main --format json --stdout
```

## GitHub Actions

Add this to `.github/workflows/vibeguard.yml` to gate newly introduced high-severity findings on pull requests. The checkout uses the PR head and fetches the history needed to find the merge base.

```yaml
name: VibeGuard
on: [pull_request]

permissions:
  contents: read

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - run: python -m pip install open-vibeguard==0.1.1
      - name: Review changes
        env:
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
        run: vibe-guard review . --base "$BASE_SHA" --fail-on high --stdout
```

## Coverage

VibeGuard detects applicable stacks from manifests (`package.json`) and source files, and reports **active packs** alongside **skipped packs** and reasons in every report:

| Pack | Trigger Signals | Included Rules |
| --- | --- | --- |
| `repo` | Always active on any repository | `SEC006` |
| `js-ts` | `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, or `package.json` | `SEC001`–`SEC005`, `API002`–`API004`, `API006`, `TEST001`–`TEST003`, `DES001` |
| `react` | `react`/`react-dom`/`next` in `package.json`, `.jsx`/`.tsx` files, or React imports | `API001`, `API005` |
| `express` | `express` in `package.json`, Express imports, or `app`/`router` route definitions | `AUTH001`–`AUTH005`, `DES002`, `DES003` |

In mixed or non-JS repositories, unrelated stack packs are automatically skipped and listed under `coverage.skipped_packs` with an explanation.

## Command reference

| Command | Purpose |
| --- | --- |
| `vibe-guard scan [path]` | Scan the repository and report findings across applicable packs. |
| `vibe-guard review [path] --base REF` | Compare the working tree against the merge base and classify findings as new, existing, or resolved. |
| `vibe-guard init [path]` | Create `vibeguard.toml` if it is absent. |
| `vibe-guard list-rules` | Show rules and their remediation guidance. |
| `vibe-guard agent-guide TOOL` | Print instructions for a coding agent. |

Scan and review support Markdown and versioned JSON. Use `--stdout` for terminal output or `--out DIR` for report files. Exit codes are `0` for a passing gate, `1` for findings at or above the configured threshold, and `2` for configuration, Git baseline, or usage errors. In review mode, only new findings count toward the gate.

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

<details>
<summary>Reproducible demo, rule reference, and limitations</summary>

## Reproducible demo

Run this in a Bash shell to create a disposable Git repository and see an existing high-severity backlog pass, a newly introduced `API005` finding fail, and a focused fix restore a passing gate:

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

</details>

## Contributing

Clone the repository and install the development dependencies:

```bash
git clone https://github.com/Nifras7/vibeguard.git
cd vibeguard
python -m pip install -e ".[dev]"
python -m pytest
```

Try the [custom rule example](https://github.com/Nifras7/vibeguard/tree/main/examples/custom_rule_example) to extend coverage, or open an [issue](https://github.com/Nifras7/vibeguard/issues) with a minimal sample if a check misses an issue or flags valid code. Custom rules are installed separately and explicitly enabled.

<details>
<summary>Maintainer release guide</summary>

## Releasing to PyPI (Maintainer Guide)

Publishing uses GitHub Actions Trusted Publishing via [.github/workflows/publish.yml](https://github.com/Nifras7/vibeguard/blob/main/.github/workflows/publish.yml) with no long-lived PyPI API tokens.

1. **Create the pending PyPI Trusted Publisher** on PyPI (`Account -> Publishing -> Add a new pending publisher`):
   - **PyPI project name:** `open-vibeguard`
   - **GitHub owner:** `Nifras7`
   - **GitHub repository:** `vibeguard`
   - **Workflow filename:** `publish.yml`
   - **GitHub environment:** `pypi`
2. **Create the matching GitHub environment:** In GitHub (`Settings -> Environments -> New environment`), create an environment named `pypi` (optionally add required reviewers).
3. **Publish release `v0.1.1`:** After CI checks pass on `main`, create and publish GitHub Release `v0.1.1` (matching `version = "0.1.1"` in `pyproject.toml`).
4. **Verify upload & public install:** Confirm the `build` and `publish` jobs succeed in GitHub Actions, then smoke-test in a clean shell:
   ```bash
   pipx install open-vibeguard
   vibe-guard --help
   vibe-guard scan .
   ```
   Project URL: https://pypi.org/project/open-vibeguard/

</details>

## License

[Apache License 2.0](https://github.com/Nifras7/vibeguard/blob/main/LICENSE).
