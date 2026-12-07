"""Rule registry and custom rule authoring API for vibe-guard."""

from dataclasses import dataclass
from importlib import metadata
from pathlib import Path
from typing import Callable

from scanner.models import Finding, Severity


@dataclass(frozen=True)
class RuleDefinition:
    """Metadata for a single VibeGuard rule."""

    rule_id: str
    title: str
    area: str
    severity: Severity
    pack: str
    applies_to: str
    description: str
    remediation: str
    verification: str = ""
    heuristic: bool = True


@dataclass(frozen=True)
class CustomRule:
    """Authoring API for installed third-party VibeGuard rules.

    Custom rules must be installed as Python packages and registered under the
    `vibeguard.rules` entry-point group, then explicitly enabled in
    `vibeguard.toml` (`custom_rules = ["CUSTOM001"]`) or via `--custom-rule`.
    """

    rule_id: str
    title: str
    area: str
    severity: Severity
    applies_to: str
    remediation: str
    check: Callable[[Path, list[Path]], list[Finding]]
    pack: str = "custom"
    description: str = ""
    verification: str = ""
    heuristic: bool = True

    def to_definition(self) -> RuleDefinition:
        """Convert to RuleDefinition metadata."""
        return RuleDefinition(
            rule_id=self.rule_id,
            title=self.title,
            area=self.area,
            severity=self.severity,
            pack=self.pack,
            applies_to=self.applies_to,
            description=self.description or self.title,
            remediation=self.remediation,
            verification=self.verification or "Re-run vibe-guard and confirm the finding is cleared.",
            heuristic=self.heuristic,
        )


BUILTIN_RULES: tuple[RuleDefinition, ...] = (
    # Security
    RuleDefinition(
        rule_id="SEC001",
        title="Hardcoded secret or API key",
        area="security",
        severity="high",
        pack="js-ts",
        applies_to="JS/TS source files (excluding tests)",
        description="Detects AWS keys, sk- tokens, and long credential string literals.",
        remediation="Move the secret to an environment variable and read it via process.env.<KEY_NAME>.",
        verification="Confirm no credential literal remains in source, rotate any exposed key, and rerun vibe-guard.",
    ),
    RuleDefinition(
        rule_id="SEC002",
        title="Dynamic code execution via eval or new Function",
        area="security",
        severity="high",
        pack="js-ts",
        applies_to="JS/TS source files",
        description="Detects eval(...) or new Function(...) calls.",
        remediation="Remove eval()/new Function() and use JSON.parse() or explicit functions.",
        verification="Run unit tests with representative inputs and verify eval/new Function no longer appears.",
    ),
    RuleDefinition(
        rule_id="SEC003",
        title="SQL query built with string concatenation or template interpolation",
        area="security",
        severity="high",
        pack="js-ts",
        applies_to="JS/TS source files",
        description="Detects query/execute/raw calls with interpolated or concatenated SQL.",
        remediation="Use parameterized queries (e.g., db.query('SELECT ... WHERE id = $1', [id])).",
        verification="Inspect the query call to confirm bound parameters are passed separately and rerun tests.",
    ),
    RuleDefinition(
        rule_id="SEC004",
        title="Overly permissive CORS configuration",
        area="security",
        severity="medium",
        pack="js-ts",
        applies_to="JS/TS source files",
        description="Detects wildcard '*' origin or bare cors() with no origin allowlist.",
        remediation="Pass an explicit origin allowlist to cors({ origin: process.env.ALLOWED_ORIGIN }).",
        verification="Verify cors() receives an explicit origin option and test allowed/disallowed origins.",
    ),
    RuleDefinition(
        rule_id="SEC005",
        title="TLS certificate verification disabled",
        area="security",
        severity="high",
        pack="js-ts",
        applies_to="JS/TS source files",
        description="Detects rejectUnauthorized: false or NODE_TLS_REJECT_UNAUTHORIZED=0.",
        remediation="Remove rejectUnauthorized: false / NODE_TLS_REJECT_UNAUTHORIZED=0 and configure proper CA certs.",
        verification="Confirm TLS verification is enabled and rerun vibe-guard.",
    ),
    RuleDefinition(
        rule_id="SEC006",
        title=".env file not excluded in .gitignore",
        area="security",
        severity="medium",
        pack="repo",
        applies_to="All repositories (.env and .gitignore)",
        description="Detects .env files present when .gitignore does not exclude .env.",
        remediation="Add '.env' and '.env.*' to .gitignore and ensure the file is not tracked by git.",
        verification="Run `git check-ignore .env` and confirm .env is ignored and untracked.",
    ),
    # API usage
    RuleDefinition(
        rule_id="API001",
        title="Direct fetch/axios call inside a React component",
        area="api_calls",
        severity="medium",
        pack="react",
        applies_to="React component files (.jsx/.tsx or React imports)",
        description="Detects fetch() or axios calls directly inside React components.",
        remediation="Move the API call into a dedicated service/API module or custom hook.",
        verification="Confirm the component delegates network calls to a service/hook and component tests pass.",
    ),
    RuleDefinition(
        rule_id="API002",
        title="External API call without timeout",
        area="api_calls",
        severity="medium",
        pack="js-ts",
        applies_to="JS/TS source files (excluding tests)",
        description="Detects axios calls without timeout and fetch calls without AbortController/signal.",
        remediation="Configure a request timeout (AbortSignal.timeout() for fetch or timeout option for axios).",
        verification="Confirm a timeout/signal option is attached to the request and rerun vibe-guard.",
    ),
    RuleDefinition(
        rule_id="API003",
        title="External API call without error handling",
        area="api_calls",
        severity="medium",
        pack="js-ts",
        applies_to="JS/TS source files (excluding tests)",
        description="Detects fetch/axios calls without enclosing try/catch or .catch().",
        remediation="Wrap the call in try/catch (and check response.ok for fetch) or chain .catch().",
        verification="Run tests covering network/HTTP failure paths and confirm error handling is present.",
    ),
    RuleDefinition(
        rule_id="API004",
        title="External API call inside a loop",
        area="api_calls",
        severity="medium",
        pack="js-ts",
        applies_to="JS/TS source files (excluding tests)",
        description="Detects fetch/axios calls inside for, while, .map, or .forEach loops.",
        remediation="Batch the request on the backend or use bounded concurrency outside a sequential loop.",
        verification="Confirm requests are batched or bounded and rerun vibe-guard.",
    ),
    RuleDefinition(
        rule_id="API005",
        title="useEffect API call without dependency array",
        area="api_calls",
        severity="high",
        pack="react",
        applies_to="React component files (.jsx/.tsx or React imports)",
        description="Detects useEffect hooks calling fetch/axios without a dependency array.",
        remediation="Add a dependency array as the second argument to useEffect (e.g., useEffect(() => { ... }, [])).",
        verification="Verify useEffect has an explicit dependency array, run component tests, and rerun vibe-guard.",
    ),
    RuleDefinition(
        rule_id="API006",
        title="External API calls without retry/backoff logic",
        area="api_calls",
        severity="low",
        pack="js-ts",
        applies_to="JS/TS source files (excluding tests)",
        description="Detects files making external API calls without retry or backoff logic.",
        remediation="Add bounded retry with exponential backoff for transient 5xx/network errors.",
        verification="Verify retry bounds/backoff in the API client and run transient-failure tests.",
    ),
    # Auth
    RuleDefinition(
        rule_id="AUTH001",
        title="Express route missing authentication middleware",
        area="auth",
        severity="high",
        pack="express",
        applies_to="Express route files",
        description="Detects non-public Express routes defined without auth middleware.",
        remediation="Add auth middleware (e.g., requireAuth) before the route handler.",
        verification="Test unauthenticated requests to the route and confirm a 401/403 response.",
    ),
    RuleDefinition(
        rule_id="AUTH002",
        title="ID-parameterized route missing ownership check",
        area="auth",
        severity="high",
        pack="express",
        applies_to="Express route files",
        description="Detects :id routes fetching records without checking req.user/req.userId/res.locals.user.",
        remediation="Verify resource.userId === req.user.id (or filter query by req.user.id) before returning data.",
        verification="Add a test where user A requests user B's ID and assert 403/404.",
    ),
    RuleDefinition(
        rule_id="AUTH003",
        title="Plaintext password storage or comparison",
        area="auth",
        severity="high",
        pack="express",
        applies_to="JS/TS auth modules",
        description="Detects password comparisons or storage without bcrypt, argon2, or scrypt.",
        remediation="Hash passwords with bcrypt/argon2 before storing and use bcrypt.compare() to verify.",
        verification="Run auth tests verifying hashed storage and rejection of wrong passwords.",
    ),
    RuleDefinition(
        rule_id="AUTH004",
        title="jwt.sign() called without expiresIn",
        area="auth",
        severity="medium",
        pack="express",
        applies_to="JS/TS auth modules",
        description="Detects jwt.sign() calls missing an expiresIn expiration option.",
        remediation="Pass { expiresIn: '15m' } (or appropriate TTL) as the options argument to jwt.sign().",
        verification="Inspect jwt.sign() options and verify expired tokens are rejected in tests.",
    ),
    RuleDefinition(
        rule_id="AUTH005",
        title="Hardcoded JWT secret",
        area="auth",
        severity="high",
        pack="express",
        applies_to="JS/TS auth modules",
        description="Detects hardcoded string literals passed to jwt.sign/verify or assigned to JWT_SECRET.",
        remediation="Load the JWT secret from process.env.JWT_SECRET and fail startup if undefined.",
        verification="Confirm JWT_SECRET is read from process.env and rerun vibe-guard.",
    ),
    # Testing
    RuleDefinition(
        rule_id="TEST001",
        title="Source file missing matching test file",
        area="testing",
        severity="medium",
        pack="js-ts",
        applies_to="JS/TS source files",
        description="Detects source or route files without a matching *.test.* or *.spec.* file.",
        remediation="Add a unit or integration test file matching the source module name.",
        verification="Run the project's test suite and confirm the new test file executes and passes.",
    ),
    RuleDefinition(
        rule_id="TEST002",
        title="Test file missing failure or edge-case assertions",
        area="testing",
        severity="low",
        pack="js-ts",
        applies_to="JS/TS test files",
        description="Detects test files with no toThrow, rejects, 4xx/5xx, or error assertions.",
        remediation="Add assertions for error/invalid inputs, rejected promises, or 4xx/5xx status codes.",
        verification="Run the test file and confirm failure-path assertions pass.",
    ),
    RuleDefinition(
        rule_id="TEST003",
        title="package.json missing working test script",
        area="testing",
        severity="medium",
        pack="js-ts",
        applies_to="Node/JS projects (package.json)",
        description="Detects package.json files without a configured 'test' script.",
        remediation='Add a "test" script in package.json (e.g., "test": "vitest run" or "jest").',
        verification="Run `npm test` and confirm it executes the test runner.",
    ),
    # Design
    RuleDefinition(
        rule_id="DES001",
        title="Source file exceeds 300 lines",
        area="design",
        severity="low",
        pack="js-ts",
        applies_to="JS/TS source files (excluding tests)",
        description="Detects JS/TS source files longer than 300 lines.",
        remediation="Split this file into smaller, focused modules (e.g., separate routes, services, and helpers).",
        verification="Confirm each split module is under 300 lines and existing tests still pass.",
    ),
    RuleDefinition(
        rule_id="DES002",
        title="Direct DB/query calls in route handler without service layer",
        area="design",
        severity="medium",
        pack="express",
        applies_to="Express route files",
        description="Detects Express route files making DB queries without importing a service/repository layer.",
        remediation="Extract database queries into a dedicated service or repository module and call it from the route.",
        verification="Confirm route handlers call service/repository functions and route tests pass.",
    ),
    RuleDefinition(
        rule_id="DES003",
        title="More than 10 routes in a single file",
        area="design",
        severity="low",
        pack="express",
        applies_to="Express route files",
        description="Detects Express files defining more than 10 route handlers.",
        remediation="Group routes by resource into separate Express Router modules.",
        verification="Confirm each router module defines <= 10 routes and route tests pass.",
    ),
)

RULES_BY_ID: dict[str, RuleDefinition] = {r.rule_id: r for r in BUILTIN_RULES}
ALL_PACKS: tuple[str, ...] = ("repo", "js-ts", "react", "express")


def get_rule_definition(rule_id: str) -> RuleDefinition | None:
    """Return built-in RuleDefinition for rule_id, if registered."""
    return RULES_BY_ID.get(rule_id)


def load_installed_custom_rules(selected_ids: list[str] | tuple[str, ...]) -> list[CustomRule]:
    """Load installed custom rules from the `vibeguard.rules` entry-point group.

    Only rules explicitly listed in `selected_ids` are returned. Never imports
    files from the scanned target repository.
    """
    if not selected_ids:
        return []
    wanted = set(selected_ids)
    loaded: list[CustomRule] = []
    eps = metadata.entry_points(group="vibeguard.rules")
    for ep in eps:
        obj = ep.load()
        rule = obj() if callable(obj) and not isinstance(obj, CustomRule) else obj
        if isinstance(rule, CustomRule) and rule.rule_id in wanted:
            loaded.append(rule)
    return loaded
