# 06 · Data Model

## Normalised Finding schema (from deck)
`{ id, rule_id, cwe, severity, file, line, snippet, language, status, fix_diff }` — extended below.

## Enums
- `Severity`: critical | high | medium | low | info
- `Confidence`: high | medium | low
- `ScanStatus`: queued | running | completed | failed
- `FindingStatus`: detected | explained | fix_proposed | approved | verified | still_open | false_positive
- `FixStatus`: proposed | approved | rejected | applied | failed_verification
- `Verdict`: resolved | still_open | new_issue_introduced | patch_rejected
- `Source`: ai | template

## Tables (SQLAlchemy 2.0; types in SQLite-compatible form)
### users
`id UUID PK · email UNIQUE NOT NULL · password_hash NOT NULL · created_at · failed_logins INT · locked_until NULL`

### scans
`id PK · user_id FK(users) · filename · language · code_text (TEXT) · patched_code_text (TEXT) · code_sha256 · patched_sha256 · status · stage · summary_json · analyzers_json · warnings_json · created_at · expires_at`

### findings
`id PK · scan_id FK ON DELETE CASCADE · rule_id · source_tool · cwe · owasp · severity · confidence · file · line · end_line · snippet · language · status · title · fingerprint (sha256 of rule_id+cwe+normalised line text) · explanation_json · impact_json · created_at`
Index: `(scan_id, severity)`, `(scan_id, fingerprint)`.

### fixes
`id PK · finding_id FK · diff TEXT · reasoning_json · source (ai|template) · status · checks_json · created_at · approved_at`

### verifications
`id PK · finding_id FK · fix_id FK · verdict · resolved_json · still_open_json · new_findings_json · sha_before · sha_after · analyzers_json · created_at`

### reports
`id PK · scan_id FK · format · path · sha256 · created_at`

### audit_log (append-only; no UPDATE/DELETE in repository)
`id PK · user_id · event · detail_json (no code, no secrets) · ip_hash · created_at`

## Fingerprinting (important for verification)
After a patch, line numbers shift. Match "same finding" by `fingerprint` = sha256 of
`rule_id + normalised(snippet)` where normalisation strips whitespace and string literal contents,
**plus** CWE + enclosing function name from the AST. A finding is **Resolved** when its fingerprint
no longer appears in the re-scan. A fingerprint appearing in the re-scan that was not in the original
= **New issue introduced**.

## State machine (per finding)
```
detected → explained → fix_proposed → approved → verified
                              ▲            │
                              │            └── (verdict still_open) → explained
                              └──── rejected / regenerate
any → false_positive (P1)
```
Invalid transitions raise HTTP 409. Implement in `domain/state_machine.py` with unit tests.

## Retention
`expires_at = created_at + RETENTION_DAYS`; a startup + daily cleanup job deletes expired scans, patched copies and reports (files + rows).

## Repository interfaces (ABCs)
`ScanRepository: create, get(user_id,id), list(user_id,limit,offset), update_status, save_patched, delete`
`FindingRepository: bulk_create, list(scan_id,filters), get, update_status, save_explanation, save_impact`
`FixRepository: create, get_for_finding, set_status`
`VerificationRepository: create, latest_for_finding`
`ReportRepository`, `UserRepository`, `AuditRepository(append, list_own)`.
Every read method takes `user_id` and filters on it (prevents IDOR).
