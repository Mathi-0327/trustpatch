# 13 · MASTER BUILD PROMPT (paste this into Antigravity / Cursor / Claude Code / any coding assistant)

> Before pasting: make sure the `TrustPatch_Build_Kit` contents (docs/, samples/, rules/, AGENTS.md, .env.example,
> docker-compose.yml) are in the project root. Paste everything between the START and END lines.
> If your assistant has a context limit, paste it in the order of the phases and say "continue with Phase N".

---------------------------- START OF PROMPT ----------------------------

# ROLE
You are a principal full-stack and application-security engineer. You will build **TrustPatch**, an
AI-assisted secure code intelligence platform, as a **fully working, secure, demo-ready prototype** for the
Acttrident AI Hackathon 2026 (Secure SDLC track). Cybersecurity judges will test it, so **correctness and
security of the tool itself matter more than visual flash.** Never claim something works without running it.

# FIRST: READ THE KNOWLEDGE PACK
Read in this order and follow them as the source of truth: `AGENTS.md`, `docs/00_PROJECT_OVERVIEW.md`,
`docs/01_PRD.md`, `docs/02_TECH_STACK.md`, `docs/03_ARCHITECTURE.md`, `docs/04_DESIGN_UX.md`,
`docs/05_API_SPEC.md`, `docs/06_DATA_MODEL.md`, `docs/07_SECURITY.md`, `docs/08_AI_INTEGRATION.md`,
`docs/09_DETECTION_RULES.md`, `docs/10_IMPLEMENTATION_PLAN.md`, `docs/11_TESTING_QA.md`, `docs/12_DEMO_AND_PITCH.md`.
Also inspect `samples/` and `rules/`. After reading, reply with a 10-line summary of what you will build and
any ambiguity you found, then proceed without waiting unless something is blocking.

# WHAT TRUSTPATCH DOES (one paragraph)
User pastes/uploads Python code → TrustPatch statically analyses it (Bandit + Semgrep with local rules + built-in
AST checker; **never executes the code**) → normalises findings → explains each in plain language with a
human-impact story (LLM optional; deterministic templates always available) → proposes a minimal secure diff →
developer approves → TrustPatch applies it to a **copy**, re-runs the same analyzers and reports each finding as
**Resolved / Still open / New issue introduced** → exports an HTML/PDF/JSON security report.
Core principle: **rules detect, AI explains, verification proves.**

# TECH (fixed — do not substitute without writing the reason in docs/DECISIONS.md)
- Backend: Python 3.11+, FastAPI, Pydantic v2, SQLAlchemy 2 (SQLite now, PostgreSQL-ready via repository pattern), argon2-cffi, PyJWT, slowapi, httpx, Jinja2, WeasyPrint, unidiff/difflib, Bandit, Semgrep, pytest.
- Frontend: React 18 + Vite + TypeScript (strict) + Tailwind + Monaco Editor + TanStack Query + React Router + Recharts + a diff viewer.
- Infra: Docker + docker-compose (non-root, read-only FS, caps dropped), Makefile.
- AI: provider interface with `none | anthropic | openai | gemini`; default `none`.

# NON-NEGOTIABLE REQUIREMENTS
1. **Never execute submitted code** (no exec/eval/import/subprocess on it). Analyzers get a file path in a private temp dir.
2. **LLM never detects.** Only analyzers create findings; LLM output is schema-validated; any failure → template fallback.
3. **Works fully offline** with `LLM_PROVIDER=none`.
4. **Verification must be real:** same analyzers on the patched copy; match findings by fingerprint (not line number);
   detect *new* findings; reject patches that fail to apply/parse/are too large/introduce banned constructs.
5. **Security controls from docs/07 all implemented** (validation, sandbox limits, redaction, CSRF header, cookies,
   rate limits, security headers/CSP, IDOR protection, Argon2id, lockout, audit log, retention, no code in logs).
6. **Handle analyzer gotchas from docs/09 §1** (Bandit exit code 1 = success with findings; Semgrep returns no snippet — read
   it from the source; strip `rules.` prefix; override CWE via normalisation table).
7. **Honest UI/report:** label AI vs Template output; include scope & limitations; never show invented findings.
8. Type hints everywhere; `ruff`, `mypy`, `tsc --noEmit` clean; no `dangerouslySetInnerHTML`; Jinja autoescape on.

# BUILD IN PHASES (stop after each phase, run the gate, report results honestly)
**Phase 0 – Scaffold & environment.** Create repo layout (docs/03 §4), Makefile, requirements (pinned), Vite app,
config via pydantic-settings, `/api/health` listing analyzer versions. *Gate:* health OK; Bandit & Semgrep run on samples.

**Phase 1 – Core engine.** Domain models/enums/state machine; Analyzer ABC + Bandit + Semgrep + AST analyzers;
sandboxed runner (temp dir 0700, no shell, timeouts, rlimits, scrubbed env); normaliser + dedupe + fingerprint;
LanguageAdapterFactory; Pipeline (Validate, Parse, Detect). CLI: `python -m app.cli scan <file>`.
*Gate:* `samples/vuln_app.py` ≥12 findings, ≥8 CWE classes (see docs/09 §6); `safe_app.py` 0 medium+; works with Semgrep disabled.

**Phase 2 – Explain / impact / fix / verify.** Template explanations for every rule in docs/09 §2; redaction (+tests);
LLMProvider interface (+None and one real provider); output validator; fix templates (docs/09 §5); patcher with the
6 patch checks (docs/08 §6); verification service; state machine wired. CLI: `fix` and `verify`.
*Gate:* ≥6 classes Resolved; patched sample parses; `eval→exec` bad patch ⇒ `new_issue_introduced`; prompt-injection and redaction tests pass.

**Phase 3 – API, persistence, auth.** Tables + repositories (SQL & in-memory), every endpoint in docs/05, middleware
(body-size limit, CORS, security headers/CSP, CSRF header, rate limits), background scan job, auth, audit log, retention.
*Gate:* integration + the 12 security tests in docs/07 §10 pass; `/docs` OpenAPI works.

**Phase 4 – Frontend.** Screens S1–S8 of docs/04: Monaco with severity gutter/line decorations, findings table with
filters, Explain tab (what/why/impact/how), Fix tab (diff + reasoning + Approve/Reject/Regenerate), Verify tab (hero
result card), status timeline, Report tab, History; loading/empty/error states; accessibility. Load-sample dropdown.
*Gate:* full path works in the browser against the real API; XSS strings render inert.

**Phase 5 – Reports.** Jinja2 HTML (self-contained), PDF via WeasyPrint with a url_fetcher that blocks network/file access,
JSON export, before/after severity chart (inline SVG), metadata (hashes, tool versions, timestamp, AI provider), limitations section.
*Gate:* opens offline; numbers match dashboard.

**Phase 6 – Hardening & polish.** Dockerfiles + compose hardening, `make self-scan` (scan TrustPatch's own code; expect 0 high),
`make audit`, `docs/SECURITY_CHECKLIST.md` (each docs/07 item ticked with evidence), README (3-command run, architecture diagram,
screenshots placeholders), seed demo data. *Gate:* fresh clone + `docker compose up` ⇒ demo path works with network off.

**Phase 7 – Demo readiness.** Rehearse docs/12 script; add a demo seed and "Load sample" entries (`vuln_app`, `safe_app`);
add a one-click "apply bad patch" demo helper clearly labelled as a demo of verification (docs `samples/malicious_patch_demo.md`).

# STYLE & QUALITY BAR
- Small modules, clear names, docstrings on public functions, no dead code, no TODO left in P0 paths.
- Every P0 acceptance criterion in docs/01 has an automated test. Coverage ≥ 70% on core services.
- Commit after each phase with message `phase-N: <summary>`.
- If a requirement is impossible or risky, pick the simplest secure alternative, write it in `docs/DECISIONS.md`, continue.
- Do NOT add features outside P0/P1 until all P0 gates pass. Do NOT hard-code findings, fake results or mock the analyzers in demo mode.

# DELIVERABLE AT THE END
1. Running app (`docker compose up` and `make dev`). 2. Passing `make test lint self-scan audit`.
3. `docs/SECURITY_CHECKLIST.md`, `docs/DECISIONS.md`, updated README. 4. A final report: what works, what's partial,
known limitations, exact commands to reproduce the demo.

Start now with the reading step, then Phase 0.

----------------------------- END OF PROMPT -----------------------------

## Follow-up prompts (use as needed)
- **Per phase:** "Continue with Phase N. Run its gate checks and show me the real output before moving on."
- **When something fails:** "Reproduce the failure, show the exact error, find the root cause, fix it, add a regression test."
- **Security review:** "Act as an attacker. Go through docs/07 threats T1–T20, try to break each against the running app, list what you tried and fix gaps."
- **Frontend polish:** "Apply docs/04 design tokens, check keyboard navigation and contrast, and make the Verify tab the visual hero."
- **Demo day:** "Run the 3-minute script in docs/12 end to end with LLM_PROVIDER=none and Wi-Fi off; list any step that fails."
- **Pitch deck:** "Using real measured numbers only, draft a Results slide and a Roadmap slide for the existing deck."
