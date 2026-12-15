# 11 · Testing & QA Plan

Security tools are judged on **correctness**. Automate everything on the demo path.

## 1. Test pyramid
| Level | Tool | Scope |
|---|---|---|
| Unit | pytest | state machine, normaliser, dedupe, fingerprinting, redaction, template explanations/fixes, patch checks, validators, AST checks |
| Integration | pytest + httpx | API endpoints with in-memory repos and real analyzers on `samples/` |
| Security | pytest | the 12 tests in doc 07 §10 |
| E2E | Playwright (or manual script) | paste → scan → explain → approve → verified → report |
| Frontend unit | Vitest + RTL | findings table, diff, status timeline, error states |
| Static | ruff, mypy, bandit (own code), `tsc --noEmit`, eslint | zero errors |
| Dependency | pip-audit, npm audit | no high/critical unresolved |

## 2. Golden tests (fixtures in `backend/tests/fixtures/`)
Copy `samples/*` as fixtures plus `expected_vuln.json` (rule/line/CWE list from doc 09 §6).
1. `vuln_app.py` → contains each expected (cwe, line) pair; ≥ 12 findings; ≥ 8 CWE classes.
2. `safe_app.py` → 0 findings with severity ≥ medium.
3. Template fix for each class → patched file parses → original fingerprint absent on re-scan.
4. All fixes applied together → 0 findings above `info`.
5. `eval→exec` patch → verdict `new_issue_introduced` and finding `B102`.
6. Patch with syntax error → `patch_rejected`, scan state unchanged.
7. Analyzer fallback: run with Semgrep disabled → AST+Bandit still find SQLi, secrets, MD5, shell=True, eval, yaml, pickle.
8. Line shift: apply a fix that adds an import at top → remaining findings still matched by fingerprint (no false "resolved"/"new").

## 3. Property / edge tests
Empty file · only comments · 5000-line file · single 2000-char line · Unicode identifiers · CRLF · tabs · BOM · syntax-error file (should still produce text-based findings + info "could not parse") · duplicate findings same line.

## 4. API contract tests
Every endpoint: success, 401, 404 (foreign), 422 (validation), 429 (rate limit). Response models validated against Pydantic schemas; no extra fields leak (`password_hash`, internal paths).

## 5. Verification-correctness checklist (manual before demo)
- [ ] Scan shows real line numbers matching the editor
- [ ] Explanations refer to the right line/snippet
- [ ] Diff applies; approved patch yields Resolved only when truly gone
- [ ] Bad patch demo shows *New issue introduced*
- [ ] Report numbers equal dashboard numbers
- [ ] Offline mode (LLM none, Wi-Fi off) still completes the loop

## 6. Commands (Makefile targets)
```
make test        # pytest -q --cov=app --cov-fail-under=70 && vitest run
make lint        # ruff check . && mypy app && (cd frontend && npm run lint && npx tsc --noEmit)
make self-scan   # bandit -r backend/app -ll && semgrep --config rules/ backend/app  (expect 0 high)
make audit       # pip-audit -r backend/requirements.txt && (cd frontend && npm audit --audit-level=high)
make e2e         # playwright test
```

## 7. Bug triage rule
Any wrong security claim (false "Resolved", missed seeded vuln, leaked secret) = P0 blocker.
