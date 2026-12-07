# vibe-guard

A read-only Python 3.11+ static CLI scanner that detects common issues in AI-generated React + Express (JS/TS) projects using fast regex and line-based heuristics.

## Project Structure

- `scanner/` — Core CLI, file walker, report renderer, and 5 detectors (`security`, `api_calls`, `auth`, `testing`, `design`)
- `tests/` — `pytest` unit tests for each detector, CLI, reporting, and sample recall
- `samples/bad-app/` — Deliberately flawed React + Express app (`EXPECTED.md` lists all 23 planted rules)
- `samples/clean-app/` — Clean reference implementation of the same app

## Requirements & Installation

- **Python:** 3.11+ (uses standard library only for the scanner)
- **Tests:** `pytest`

Install in editable mode:

```bash
pip install -e .
```

Or run directly without installation using Python's standard library:

```bash
python -m scanner.cli scan <path>
```

## Usage

```bash
vibe-guard scan <path> [--format md|json|both] [--out DIR] [--min-severity low|medium|high] [--fail-on low|medium|high]
```

- `--format`: `md` (default), `json`, or `both`
- `--out`: Output directory for `vibe-guard-report.md` / `vibe-guard-report.json` (default: `.`)
- `--min-severity`: Filter findings below `low` (default), `medium`, or `high`
- `--fail-on`: Exit with code `1` if any finding meets or exceeds this severity (default: `high`), otherwise `0`

Run the test suite:

```bash
pytest -v
```

## Rules (5 Areas, 23 Rules)

### Security (`scanner/detectors/security.py`)

| Rule ID | Severity | Description |
| --- | --- | --- |
| `SEC001` | high | Hardcoded secrets (AWS `AKIA...`, `sk-...` keys, or credential string literals; ignores `process.env`, placeholders, and tests) |
| `SEC002` | high | `eval(...)` or `new Function(...)` dynamic code execution |
| `SEC003` | high | SQL built via string concatenation or template interpolation inside `query`/`execute`/`raw` calls |
| `SEC004` | medium | CORS wildcard origin `"*"` or bare `cors()` with no options |
| `SEC005` | high | TLS verification disabled (`rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`) |
| `SEC006` | medium | `.env` file present but not listed in `.gitignore` |

### API Usage (`scanner/detectors/api_calls.py`)

| Rule ID | Severity | Description |
| --- | --- | --- |
| `API001` | medium | `fetch`/`axios` call directly inside a React component file |
| `API002` | medium | External call with no timeout (`axios` without `timeout`, `fetch` without `AbortController`/`signal`) |
| `API003` | medium | External call with no `try/catch` or `.catch()` error handling |
| `API004` | medium | External call inside a loop (`for`, `while`, `.map`, `.forEach`) |
| `API005` | high | `useEffect` calling an API with no dependency array |
| `API006` | low | File performs external API calls with no retry/backoff logic anywhere in the file |

### Auth (`scanner/detectors/auth.py`)

| Rule ID | Severity | Description |
| --- | --- | --- |
| `AUTH001` | high | Express routes without auth middleware (excluding `/login`, `/register`, `/health`, `/public`, `/static`) |
| `AUTH002` | high | Route with `:id` parameter fetching by ID without ownership check (`req.user`/`req.userId`/`res.locals.user`) |
| `AUTH003` | high | Plaintext password storage or comparison without `bcrypt`, `argon2`, or `scrypt` in the file |
| `AUTH004` | medium | `jwt.sign()` called without `expiresIn` |
| `AUTH005` | high | Hardcoded JWT secret |

### Testing (`scanner/detectors/testing.py`)

| Rule ID | Severity | Description |
| --- | --- | --- |
| `TEST001` | medium | Source or route file with no matching `*.test.*` or `*.spec.*` file |
| `TEST002` | low | Test file with no failure or edge-case assertions (`toThrow`, `rejects`, `4xx`/`5xx`, `"error"`, `"invalid"`) |
| `TEST003` | medium | Missing working `"test"` script in `package.json` |

### Design (`scanner/detectors/design.py`)

| Rule ID | Severity | Description |
| --- | --- | --- |
| `DES001` | low | Source file exceeds 300 lines |
| `DES002` | medium | Database/query calls directly inside route handler files without a service or repository layer |
| `DES003` | low | More than 10 routes defined in a single file |

## Example Report Excerpt (`samples/bad-app`)

```markdown
# Vibe-Guard Scan Report

- **Target:** `samples\bad-app`
- **Scan Date:** 2026-12-07 17:11:27 UTC
- **Score:** 0/100
- **Total Findings:** 38

## Summary by Severity

- **High:** 20
- **Medium:** 14
- **Low:** 4

### api_calls

- **[API005] (HIGH)** `client/src/Dashboard.jsx:7` — useEffect performs an API call without a dependency array (risks infinite request loop).
  - **Fix:** Add a dependency array as the second argument to useEffect (e.g., useEffect(() => { ... }, [])).
- **[API001] (MEDIUM)** `client/src/Dashboard.jsx:8` — Direct fetch/axios call inside a React component file.
  - **Fix:** Move the API call into a dedicated service/API module or custom hook.
```

## Limitations & False Positives / Negatives

- **Regex and line-based heuristics (no AST):** `vibe-guard` does not parse JS/TS into an AST or perform cross-file data-flow/taint analysis. Multi-line expressions, wrapped helpers, or aliased functions may be missed (false negatives).
- **Middleware & wrapper conventions:** `AUTH001` and `DES002` look for common naming patterns (`auth`, `requireAuth`, `service`, `repository`). Non-standard middleware names or custom wrapper modules can trigger false positives.
- **Test file matching:** `TEST001` matches by file stem (`orders.js` -> `orders.test.js`); integration tests covering multiple modules under a different filename will still flag individual files.
- **Multi-line comments & string literals:** Only single-line `//` and leading `*` / `/*` lines are skipped; patterns inside multi-line block comments or template strings may still match.
