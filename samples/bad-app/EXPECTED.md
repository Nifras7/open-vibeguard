# Expected Findings in `samples/bad-app`

Each planted flaw below is expected to be reported by `vibe-guard scan samples/bad-app`:

| rule_id | file | line | description |
| --- | --- | --- | --- |
| SEC001 | server/app.js | 8 | Hardcoded AWS access key |
| SEC002 | server/app.js | 14 | `eval(req.body.expr)` |
| SEC003 | server/app.js | 19 | SQL template literal with `${req.query.status}` |
| SEC004 | server/app.js | 6 | `cors()` with no origin allowlist |
| SEC005 | server/app.js | 9 | `NODE_TLS_REJECT_UNAUTHORIZED = "0"` |
| SEC006 | .env | 1 | `.env` not listed in `.gitignore` |
| API001 | client/src/Dashboard.jsx | 8 | `fetch()` directly in React component |
| API002 | client/src/Dashboard.jsx | 8 | `fetch()` without `AbortController`/signal |
| API003 | client/src/Dashboard.jsx | 8 | `fetch()` without `try/catch` or `.catch()` |
| API004 | client/src/Dashboard.jsx | 15 | `axios.post()` inside `for` loop |
| API005 | client/src/Dashboard.jsx | 7 | `useEffect` calling `fetch()` with no dependency array |
| API006 | client/src/Dashboard.jsx | 8 | No retry/backoff logic in file |
| AUTH001 | server/app.js | 18 | `/api/orders` route with no auth middleware |
| AUTH002 | server/app.js | 23 | `/api/orders/:id` fetches by ID without ownership check |
| AUTH003 | server/auth.js | 6 | Plaintext password comparison without bcrypt/argon2/scrypt |
| AUTH004 | server/auth.js | 7 | `jwt.sign()` without `expiresIn` |
| AUTH005 | server/auth.js | 3 | Hardcoded `JWT_SECRET` |
| TEST001 | server/app.js | 1 | No matching test file for `app.js` |
| TEST002 | client/src/Dashboard.test.jsx | 1 | Test file lacks failure/edge-case assertions |
| TEST003 | package.json | 1 | Missing `"test"` script in `package.json` |
| DES001 | server/auth.js | 301 | File exceeds 300 lines |
| DES002 | server/app.js | 19 | Direct `db.query()` in route file without service layer |
| DES003 | server/app.js | 34 | More than 10 routes in a single file |
