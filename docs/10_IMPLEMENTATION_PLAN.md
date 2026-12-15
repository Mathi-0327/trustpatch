# 10 · Implementation Plan (phased, test-gated)

Team of 2. Suggested split: **Chethana = frontend + UX + report/pitch**, **Mathiyazhagan = backend + analyzers + security**; pair on AI + verification.
Adjust hours to the hackathon window; each phase has a gate that MUST pass before moving on.

## Phase 0 — Setup (1 h)
- Repo scaffold per doc 03 layout, `Makefile` (`dev`, `test`, `lint`, `self-scan`, `audit`), `.env`, venv, `npm create vite`.
- Install Bandit + Semgrep; run both on `samples/` to confirm (doc 09 §6 numbers).
- **Gate:** `GET /api/health` shows analyzer versions; frontend loads "Hello TrustPatch".

## Phase 1 — Core engine, no UI (4–5 h) ★ most important
1. `domain/` models, enums, state machine (+tests).
2. `analyzers/`: base, runner (sandboxed subprocess, timeouts, rlimits), bandit, semgrep, ast_checks, normalise, dedupe.
3. `pipeline/`: ScanContext + Validate → Parse → Detect stages.
4. CLI harness: `python -m app.cli scan samples/vuln_app.py` prints normalised JSON.
- **Gate:** vuln sample → ≥ 12 findings / ≥ 8 CWE; safe sample → 0 high/critical; runs with Semgrep uninstalled (AST+Bandit fallback); security tests 1,2,8 pass.

## Phase 2 — Explain, impact, fix, verify (4–5 h)
1. `ai/templates.py` (all rules), `redact.py` (+tests), `provider.py` (None + one real provider), `validator.py`.
2. `fixes/templates.py`, `patcher.py` (difflib diff + checks), `verify.py` (fingerprint compare).
3. Explain + Remediate stages wired into pipeline.
- **Gate:** CLI `fix` + `verify` on vuln sample: ≥ 6 classes Resolved; bad-patch demo → `new_issue_introduced`; prompt-injection + redaction tests pass; works with `LLM_PROVIDER=none`.

## Phase 3 — API + persistence + auth (3–4 h)
SQLAlchemy tables, repositories (SQL + in-memory), all endpoints of doc 05, middleware (headers, CORS, CSRF, rate limit, body-size), auth with Argon2id + JWT cookie, background scan job, audit log, retention job.
- **Gate:** API integration tests green incl. IDOR (6), 413/422 (3), CSRF (11), lockout (10); OpenAPI at `/docs`.

## Phase 4 — Frontend (5–6 h)
Auth pages → workspace layout → Monaco + decorations → findings table → explain/impact cards → diff view → verify card → status timeline → report tab → history → states (loading/empty/error) → a11y pass.
- **Gate:** full demo path works in browser against the real API; XSS test (9) inert.

## Phase 5 — Reports (1.5 h)
Jinja2 HTML (self-contained, autoescape), WeasyPrint PDF (blocked url_fetcher), JSON export, severity chart (inline SVG), before/after table.
- **Gate:** report opens offline; PDF renders; metadata (hash, versions, timestamp) present.

## Phase 6 — Hardening & polish (2–3 h)
Docker (non-root, read-only, caps dropped), `make self-scan` (TrustPatch scans itself), `pip-audit`/`npm audit`, SECURITY_CHECKLIST.md fully ticked, README with 3-command run, screenshots, seed demo user + samples.
- **Gate:** fresh clone → `docker compose up` → demo path works with Wi-Fi off.

## Phase 7 — Demo rehearsal (1–2 h)
Follow doc 12. Record a backup video. Pre-load scans in history. Prepare offline + online modes.

## Stretch (only after all gates pass)
JS support · approve-all · false-positive marking · zip upload · pip-audit SCA tab · HMAC-signed reports · SSE progress.

## Risk-adjusted cut line
If time is short, **cut in this order**: JS → zip → SCA → history page polish → PDF (keep HTML) → auth (use single demo user) → *never cut*: detection, template explanations, fix+verify, security controls on analyzers, honest labelling.

## Definition of Done (project)
All P0 FR met · acceptance numbers in doc 09 §6 reproduced by automated tests · all 12 security tests pass · `SECURITY_CHECKLIST.md` complete · demo runs offline · README accurate · no claim in UI/pitch that the code doesn't back.
