# 05 · REST API Specification (base `/api`)

Conventions: JSON; auth by httpOnly cookie `tp_session` (JWT); all IDs are UUIDv4; timestamps ISO-8601 UTC.
Errors: `{"error":{"code":"VALIDATION_ERROR","message":"...","request_id":"..."}}`.
CSRF: cookie SameSite=Strict + custom header `X-Requested-With: TrustPatch` required on state-changing calls.

## Health
`GET /api/health` → `{"status":"ok","version":"1.0.0","analyzers":{"bandit":"1.7.x","semgrep":"1.x","ast":"1.0"},"llm_provider":"none"}`

## Auth
| Method | Path | Body | Response |
|---|---|---|---|
| POST | `/auth/register` | `{email,password}` (pw ≥ 10 chars) | 201 `{id,email}` |
| POST | `/auth/login` | `{email,password}` | 200 + Set-Cookie |
| POST | `/auth/logout` | – | 204 |
| GET | `/auth/me` | – | `{id,email}` |
Login: constant-time compare, generic error "Invalid credentials", lockout/backoff after 5 fails per 15 min.

## Scans
### `POST /scans`
Request:
```json
{"filename":"app.py","language":"python","code":"...","options":{"use_ai":true}}
```
Response 202: `{"id":"<uuid>","status":"queued"}`
Errors: 413 too large · 415 unsupported language/type · 422 invalid encoding · 429 rate limit.

### `GET /scans/{id}`
```json
{
 "id":"uuid","status":"queued|running|completed|failed","stage":"detect",
 "filename":"app.py","language":"python","code_sha256":"...","created_at":"...",
 "summary":{"total":14,"by_severity":{"critical":2,"high":5,"medium":4,"low":2,"info":1},
            "resolved":0,"open":14},
 "analyzers":[{"name":"bandit","version":"1.7.9","ok":true,"findings":9,"ms":820}],
 "warnings":["semgrep unavailable: using bandit+ast only"]
}
```
### `GET /scans/{id}/code` → `{"code":"..."}` (original) · `GET /scans/{id}/patched` → current patched copy
### `GET /scans` → list (paginated `?limit=20&offset=0`) · `DELETE /scans/{id}` → 204 (cascade)

## Findings
### `GET /scans/{id}/findings?severity=&status=`
Finding object (the normalised schema, plus AI fields):
```json
{
 "id":"uuid","scan_id":"uuid","rule_id":"B608","source_tool":"bandit",
 "cwe":"CWE-89","owasp":"A03:2021-Injection","severity":"high","confidence":"medium",
 "file":"app.py","line":42,"end_line":42,"snippet":"query = f\"SELECT ...\"",
 "language":"python","status":"fix_proposed",
 "title":"SQL injection via string formatting",
 "explanation":{"what":"...","why_it_matters":"...","how_exploited":"...","how_to_fix":"...","source":"ai|template"},
 "impact":{"who_is_affected":["users","accounts"],"level":"high","story":"..."},
 "fix":{"id":"uuid","diff":"--- a/app.py\n+++ b/app.py\n@@ ...","reasoning":["..."],"source":"ai|template","status":"proposed|approved|rejected|applied"},
 "verification":null
}
```
### `GET /findings/{id}` · `POST /findings/{id}/false-positive` (P1)
### `POST /findings/{id}/explain` → regenerate explanation (rate-limited)
### `POST /findings/{id}/fix/regenerate` → new fix proposal

## Fix & verify
### `POST /findings/{id}/fix/approve`
Applies diff to the scan's **patched copy**, runs verification of the whole file, returns:
```json
{
 "finding_id":"uuid","verdict":"resolved|still_open|new_issue_introduced|patch_rejected",
 "resolved":[{"finding_id":"uuid"}],
 "still_open":[],
 "new_findings":[{"rule_id":"B307","line":12,"severity":"high","title":"..."}],
 "patch_checks":{"applies_cleanly":true,"parses":true,"changed_line_ratio":0.04},
 "code_sha256_before":"...","code_sha256_after":"...",
 "analyzers":[{"name":"bandit","version":"..."}]
}
```
### `POST /findings/{id}/fix/reject` → 204
### `POST /scans/{id}/fix/approve-all` (P1) → applies all proposed fixes sequentially, verifies once at the end and per fix

## Reports
`POST /scans/{id}/reports` body `{"format":"html|pdf|json"}` → `201 {"id","format","download_url"}`
`GET /reports/{id}/download` → file (`Content-Disposition: attachment`, correct MIME, `X-Content-Type-Options: nosniff`)

## Samples
`GET /samples` → `[{"id":"vuln_app","name":"Vulnerable Flask app","language":"python"}]` · `GET /samples/{id}` → `{"code":"..."}`

## Audit (P1)
`GET /audit?limit=50` → own events only.

## Status codes policy
400 malformed · 401 unauth · 403 forbidden · 404 not found OR not yours · 409 invalid state transition · 413 · 415 · 422 · 429 · 500 generic.
OpenAPI docs at `/docs` (disable in production env).
