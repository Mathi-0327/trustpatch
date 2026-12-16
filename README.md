# TrustPatch — AI-Assisted Secure Code Intelligence & Closed-Loop Remediation Platform

> *"AI Can Write Your Code. TrustPatch Proves It's Safe."*

**GitHub Repository:** [https://github.com/Mathi-0327/trustpatch](https://github.com/Mathi-0327/trustpatch)  
**Live Production Web App (Vercel):** [https://trustpatch-blond.vercel.app](https://trustpatch-blond.vercel.app)  
**Live Backend API (Render):** [https://trustpatch-api.onrender.com](https://trustpatch-api.onrender.com)

---

## Table of Contents
1. [Executive Overview](#1-executive-overview)
2. [End-to-End Walkthrough (From Scratch to Finish)](#2-end-to-end-walkthrough-from-scratch-to-finish)
3. [Core Functionality](#3-core-functionality)
4. [System Architecture Documentation](#4-system-architecture-documentation)
5. [Technical Excellence & Innovation](#5-technical-excellence--innovation)
6. [Security & Privacy Controls](#6-security--privacy-controls)
7. [Performance & Scalability](#7-performance--scalability)
8. [Real-World Applicability](#8-real-world-applicability)
9. [Installation & Deployment Guide](#9-installation--deployment-guide)
10. [Testing & Benchmarking Evidence](#10-testing--benchmarking-evidence)
11. [Repository Structure & Scope Notes](#11-repository-structure--scope-notes)

---

## 1. Executive Overview

Modern developers routinely paste, generate, and refactor code using AI assistants. Existing tools either point out security alerts without fixing them, or auto-generate patches without proving the fix actually eliminated the vulnerability without introducing regressions.

**TrustPatch** closes the entire secure software development lifecycle (**Secure SDLC**) in one verifiable loop:

```text
Detect (Deterministic Rules) → Explain (Plain English + Impact) → Fix (Minimal Diffs) → Verify (Isolated Re-Scan + SHA-256) → Report (PDF / HTML / JSON)
```

Every architectural decision follows three non-negotiable engineering guarantees:
1. **Zero Code Execution:** Submitted code is never imported, `eval()`ed, or executed — it is parsed strictly as text/AST and inspected via sandboxed static analyzers.
2. **Rules Detect, AI Explains:** Vulnerability detection and patch verification come strictly from deterministic static analyzers (Bandit, Semgrep, Python AST, Multi-Language Pattern Engine, and Universal Syntax Checker), never LLM guesses.
3. **Offline-First & Self-Verifying:** All scanning, explanations, diffs, verification proofs, and PDF/HTML/JSON reports work 100% offline (`LLM_PROVIDER=none`) and re-scan a patched copy before marking any finding **Verified**.

---

## 2. End-to-End Walkthrough (From Scratch to Finish)

Here is how TrustPatch works from the moment a user opens the application to exporting a signed-off audit report:

1. **Authentication & Account Persistence**
   - **Email + Argon2id Sign-Up / Sign-In:** Registered accounts store persistent scan history and audit trails permanently in **Supabase PostgreSQL** (`RETENTION_DAYS=0`).
   - **Google OAuth 2.0 + PKCE (`S256`):** One-click **"Continue with Google"** exchanges an authorization code via PKCE + signed `tp_oauth_state` CSRF cookie and maps verified Gmail/Workspace identities cleanly into the same `users` table so existing scan history stays intact.
   - **Forgot & Reset Password:** Issues single-use, 30-minute expiring reset tokens stored only as **SHA-256** hashes (`password_reset_tokens`), sends reset links via **Gmail SMTP** (or **Resend** / dev fallback), and clears failed-login lockouts upon reset.
   - **Instant Sandbox Demo Mode:** One-click **"Try demo sample (no signup required)"** signs into a sandbox account (`demo@trustpatch.local`) with automatic 7-day retention cleanup.

2. **Code Ingestion (Single File, Folder, `.zip`, or Sample)**
   - Users can paste code into **Monaco Editor**, upload a single source file, select an entire **project folder** (`webkitdirectory`), upload a **`.zip` archive** (parsed client-side via `JSZip`), or drag-and-drop files/folders directly onto the Studio.
   - A debounced live syntax & pattern pre-check (`POST /api/scans/check`) provides immediate inline diagnostics while editing without waiting for a full scan.
   - For multi-file folders/archives, the **Project Explorer** pane lets users scan individual files or run a batch scan (`POST /api/scans/batch`, up to 25 files per batch).

3. **Pipeline Execution (`POST /api/scans`)**
   - `ValidateStage` → verifies UTF-8 encoding, rejects NUL/control bytes, enforces size/line limits (`200 KB` / `5,000` lines), and sanitizes filenames against path traversal.
   - `ParseStage` → parses Python AST safely (`ast.parse`) and records partial parse warnings without halting non-Python or syntactically broken submissions.
   - `DetectStage` → runs configured analyzers concurrently inside an isolated temp directory (`BanditAnalyzer`, `SemgrepAnalyzer` when enabled, `AstAnalyzer`, `GenericPatternAnalyzer`, and `SyntaxAndErrorAnalyzer`), normalizes findings to CWE + OWASP Top 10 categories, and deduplicates by SHA-256 fingerprint.
   - `ExplainStage` & `RemediateStage` → attaches plain-English explanations, human-impact cards, and minimal unified diffs (with automatic secret redaction before any optional LLM call).

4. **Review, Fix & Closed-Loop Verification**
   - **Findings Tab:** Filterable list by severity (`critical`, `high`, `medium`, `low`, `info`) and remediation status, with one-click **Approve & verify all**.
   - **Explain Tab:** Plain-language breakdown of *what* is wrong, *why* it matters, *how* attackers exploit it, and *who* is affected.
   - **Fix Tab:** Three synchronized inspection modes — **All Errors & Fixes** (stacked before/after cards for every actionable issue in the file), **Full File Diff**, and **Selected Finding** — plus live custom diff editing or regeneration.
   - **Verify Tab:** Re-scans the patched copy through the same analyzer pipeline and outputs the **Verdict** (`resolved`, `still_open`, `new_issue_introduced`, `patch_rejected`), 6-point safety check metrics (`applies_cleanly`, `parses`, `changed_line_ratio`, etc.), and before/after **SHA-256 hashes**.

5. **Audit Reporting & Export**
   - **Report Tab:** Displays syntax vs security breakdowns, Before vs After severity bar charts (`Recharts`), downloadable corrected source code (`GET /api/scans/{id}/download`), and structured **PDF** (`fpdf2` / `WeasyPrint`), **HTML** (`Jinja2`), and **JSON (`2.0`)** exports — regenerated cleanly from Postgres even across ephemeral cloud restarts.

---

## 3. Core Functionality

| Capability | Details |
| --- | --- |
| **Supported Languages (14 + Auto-Detect)** | Python, JavaScript, TypeScript, Java, Go, C, C++, C#, PHP, Ruby, Rust, SQL, Shell/Bash, YAML/Config, and Generic/Other |
| **Ingestion Modes** | Paste / Monaco Editor, Single File upload, Folder upload (`webkitdirectory`), `.zip` archive (`JSZip`), Drag-and-Drop, Built-in Vulnerable Samples |
| **Security & Quality Analyzers** | `Bandit` (Python), `Semgrep` (custom YAML rules when RAM >= 2 GB / local), `AstAnalyzer` (14 Python AST rules), `GenericPatternAnalyzer` (14 cross-language CWE rules), `SyntaxAndErrorAnalyzer` (brackets, strings, keyword typos, missing headers, indentation) |
| **Automated Fix Templates** | Deterministic templates for SQLi (`CWE-89`), Command Injection (`CWE-78`), Hardcoded Secrets (`CWE-798`), Weak Hashes (`CWE-327`), Insecure Random (`CWE-330`), `eval`/`exec` (`CWE-95`), Pickle/YAML Deserialization (`CWE-502`), Path Traversal (`CWE-22`), Template XSS (`CWE-79`), TLS/Timeouts (`CWE-295`/`CWE-400`), Debug/Bind-All (`CWE-489`/`CWE-605`), plus syntax & multi-language templates |
| **Batch & Single Verification** | Single-finding verification + bottom-to-top batch patch relocation (`Approve & verify all`) verified in one analyzer pass |
| **Authentication & History** | Email/Argon2id login, Google OAuth 2.0 + PKCE, Forgot/Reset Password (Gmail SMTP / Resend / Dev), Demo Sandbox, Scan History & Tamper-Evident Audit Log |
| **Exports & CLI** | Executive PDF, standalone HTML, machine-readable JSON `2.0`, fixed source file download, and offline Python CLI (`scan`, `fix`, `verify`) |

---

## 4. System Architecture Documentation

### High-Level Architecture

```mermaid
flowchart LR
    User["Browser / Mobile UI (React 18 + TS + Monaco)"] -->|"HTTPS + HttpOnly Cookie + X-Requested-With"| Vercel["Vercel Edge (/api/* Same-Origin Rewrite)"]
    Vercel -->|"HTTPS Reverse Proxy"| API["FastAPI Backend (Render Docker Container)"]
    API -->|"SQLAlchemy 2.0 + psycopg3 Pooler (SSL)"| DB[("Supabase PostgreSQL")]
    API -->|"Subprocess Sandbox (Scrubbed Env + rlimits)"| Analyzers["Static Analyzers (Bandit · AST · Syntax · Multi-Lang · Semgrep*)"]
    API -->|"OAuth 2.0 PKCE + UserInfo"| Google["Google Identity"]
    API -->|"STARTTLS Port 587 / HTTPS"| Mail["Gmail SMTP / Resend"]
    API -->|"Optional Redacted Prompt"| LLM["Optional LLM (Off by default)"]
```

*\*Note: `Semgrep` runs automatically locally and on containers with >= 2 GB RAM; on Render's 512 MB Free tier `ENABLE_SEMGREP` defaults to `false` so `Bandit + AST + GenericPattern + Syntax` run without OOM.*

### Backend Layer Breakdown (`backend/app/`)
- **`main.py` & `config.py`:** Typed `pydantic-settings` config, production secret validation (`assert_production_safe`), lifespan startup hook (`init_db()`, analyzer version cache warming, stale interrupted scan recovery via `fail_stale_scans`, and expired guest scan cleanup).
- **`core/` (`middleware.py`, `security.py`, `rate_limit.py`, `redact.py`, `errors.py`, `logging.py`):**
  - `BodySizeLimitMiddleware` (ASGI pre-parse request size cap at `262,144` bytes).
  - `SecurityAndCsrfMiddleware` (CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `HSTS` in production, and mandatory `X-Requested-With: TrustPatch` CSRF header on state-changing `/api/*` requests).
- **`api/` (`auth.py`, `scans.py`, `findings.py`, `fixes.py`, `reports.py`, `audit.py`, `samples.py`, `health.py`, `deps.py`):** Strict Pydantic v2 `extra="forbid"` schemas and IDOR-safe repository lookups scoped by `current_user.id`.
- **`pipeline/` (`pipeline.py`, `stages.py`, `context.py`):** Composable async stage runner driving `ValidateStage → ParseStage → DetectStage → ExplainStage → RemediateStage`.
- **`analyzers/` (`factory.py`, `runner.py`, `bandit.py`, `semgrep.py`, `ast_checks.py`, `multi_lang.py`, `syntax_checks.py`, `normalise.py`, `languages.py`):** Runs external binaries via `asyncio.create_subprocess_exec` with scrubbed environment variables, concurrency semaphore (`4`), and POSIX `RLIMIT_CPU` / `RLIMIT_AS` / `RLIMIT_FSIZE`.
- **`fixes/` (`patcher.py`, `templates.py`, `multi_lang_templates.py`, `syntax_fixes.py`, `verify.py`):** Unified diff generation, 6-point safety gate (`PatchCheckResult`), and `VerificationService`.
- **`reports/` (`generator.py`, `templates/report.html.j2`):** Generates executive PDF (`fpdf2` / `WeasyPrint`), HTML (`Jinja2`), and JSON (`2.0`) artifacts.
- **`db/` & `repositories/` (`tables.py`, `session.py`, `base.py`, `sql.py`, `memory.py`):** Repository abstraction with both SQLAlchemy 2.0 (SQLite + Supabase PostgreSQL) and in-memory implementations across 8 relational tables (`users`, `scans`, `findings`, `fixes`, `verifications`, `reports`, `audit_log`, `password_reset_tokens`).

### Frontend Layer Breakdown (`frontend/src/`)
- **`App.tsx` & `api/client.ts`:** Route protection (`/`, `/scans/:scanId`, `/history`, `/reset-password`), cold-start automatic `GET` retries (`502`/`503`/`504` up to 3 attempts), cold-start wake-up UX, and `ApiError` normalization.
- **`pages/AuthPage.tsx` & `ResetPasswordPage.tsx`:** Zero-blue neutral Alabaster/Obsidian light & dark themes, Email/Password sign-in & registration, Google OAuth button, Forgot Password mode, and Demo Sandbox launch.
- **`pages/WorkspacePage.tsx` & Components:** Split-pane Monaco Editor + Inspection Studio (`FindingsPanel`, `ExplainPanel`, `FixPanel`, `DiffViewer`, `VerifyPanel`, `ReportPanel`, `ProjectExplorerPane`, `StatusTimeline`), mobile-responsive layouts, and client-side folder/`.zip` ingestion (`utils/projectIngestion.ts`).

---

## 5. Technical Excellence & Innovation

1. **Closed-Loop Patch Verification:** Instead of blindly trusting generated fixes, TrustPatch patches an isolated string copy (`VerificationService`), rejects invalid syntax or oversized edits (`changed_line_ratio`), re-executes the detection pipeline, and compares finding fingerprints before/after so regressions (`new_issue_introduced`) are immediately surfaced.
2. **Co-Located & Relocated Multi-Fix Batching:** When multiple vulnerabilities share the same file or even the same line (e.g., `B201` + `B104` on `app.run(debug=True, host="0.0.0.0")`, or `B501` + `B113` on `requests.get(..., verify=False)`), `approve_all_fixes` in `scan_service.py` applies patches bottom-to-top, relocates line offsets shifted by added imports, recognizes co-located already-remediated lines, and verifies all fixes in a **single** re-scan.
3. **Resilient Cloud Architecture:** Vercel's `/api/*` rewrite keeps authentication cookies first-party/same-origin across mobile browsers (avoiding Safari ITP third-party cookie drops), while Postgres storage + on-demand report regeneration ensures report downloads survive ephemeral container restarts.

---

## 6. Security & Privacy Controls

- **Static-Only Guarantee:** Zero `exec()`, `eval()`, `importlib`, or execution of user-submitted code anywhere in the codebase (`AGENTS.md` Golden Rule #1).
- **Subprocess Sandboxing:** External analyzers (`bandit`, `semgrep`) run without a shell (`create_subprocess_exec`), with environment variables stripped (`_scrubbed_env`), private temporary files (`0700` dir), and POSIX memory/CPU/file-size `rlimits`.
- **Credential & Token Security:**
  - Passwords hashed with **Argon2id** (`time_cost=3, memory_cost=65536, parallelism=2`) + dummy verification on unknown emails + 5-failure account lockout (15 min).
  - Session tokens stored in `HttpOnly`, `SameSite=Lax` (and `Secure` in production) JWT cookies (`tp_session`), never `localStorage`.
  - Google OAuth uses Authorization Code + **PKCE (`S256`)** + signed short-lived CSRF state cookie + `email_verified=true` enforcement.
  - Password reset tokens are high-entropy 256-bit secrets stored strictly as **SHA-256 hashes**, single-use, 30-minute TTL, with anti-enumeration responses.
- **Privacy & Secret Redaction:** API keys, tokens, and credentials in code snippets are redacted (`core/redact.py`) before any optional LLM call; client IPs in `audit_log` are HMAC/SHA-256 hashed (`hash_client_ip`); audit events never store submitted source code.
- **IDOR & Input Protections:** Every scan, finding, fix, verification, and report lookup filters by `user_id == current_user.id`; strict Pydantic `extra="forbid"` models; path-traversal filename sanitization; CSP and security headers on every response.

---

## 7. Performance & Scalability

- **Eliminated N+1 Database Round-Trips:** Added bulk SQL repository operations (`bulk_create`, `bulk_update_status`, `bulk_set_status`, `list_latest_for_scan`) across `SqlScanRepository`, `SqlFindingRepository`, `SqlFixRepository`, and `SqlVerificationRepository`, collapsing dozens of per-finding remote Supabase round-trips down to single batch queries.
- **Render 512 MB RAM & Proxy Timeout Optimization:** `prefer_fast_pdf` (`fpdf2`) replaces multi-second WeasyPrint rendering on low-CPU containers (~5.49s live PDF export vs ~27.19s), and single-pass `approve_all_fixes` keeps end-to-end batch remediation comfortably within Vercel's proxy timeout.
- **Multi-File Scalability:** Supports single files, folder trees, and `.zip` archives with client-side binary/oversized file filtering (`node_modules`, `.git`, images excluded) and batch scanning up to 25 files per request (`POST /api/scans/batch`).

---

## 8. Real-World Applicability

- **AI-Generated Code Auditing:** Developers using Copilot, ChatGPT, Claude, or Gemini can drop generated modules or zipped repos into TrustPatch to verify they are free of injection, weak crypto, hardcoded secrets, or syntax typos before committing.
- **Pre-Commit & CI Gate (`app.cli`):** Teams can run `python -m app.cli scan / fix / verify` offline in CI pipelines without external API dependencies.
- **Security Compliance & Client Handoff:** Consultants, students, and engineering teams can export clean executive **PDF**, **HTML**, and structured **JSON `2.0`** remediation reports backed by SHA-256 verification hashes.

---

## 9. Installation & Deployment Guide

### Option A — Local Development (Backend + Frontend)

1. **Clone & configure environment:**
   ```bash
   git clone https://github.com/Mathi-0327/trustpatch.git
   cd trustpatch
   cp .env.example .env
   ```
   *(Local runs work out-of-the-box with SQLite and `LLM_PROVIDER=none`, or point `DATABASE_URL` to Supabase PostgreSQL.)*

2. **Start the Backend (FastAPI):**
   ```bash
   cd backend
   python -m venv .venv
   # Windows PowerShell:
   .venv\Scripts\python -m pip install -r requirements.txt
   .venv\Scripts\python -m app.seed
   .venv\Scripts\python -m uvicorn app.main:app --reload --port 8000
   ```
   *(On macOS/Linux, use `.venv/bin/python` instead of `.venv\Scripts\python`.)*

3. **Start the Frontend (React + Vite) in a second terminal:**
   ```bash
   cd frontend
   npm install
   npm run dev
   ```
   Open **http://localhost:5173** and click **Launch Demo** (or register your own account).

### Option B — CLI Usage (Offline)

```bash
cd backend
python -m app.cli scan ../samples/vuln_app.py
python -m app.cli fix ../samples/vuln_app.py
python -m app.cli verify ../samples/vuln_app.py
```

### Option C — Docker Compose

```bash
cp .env.example .env
docker compose up --build
```

### Option D — Cloud Deployment (Vercel + Render + Supabase)

1. **Database (Supabase PostgreSQL):** Copy the **Session Pooler** URI (`postgresql://postgres.[REF]:[PASSWORD]@aws-1-[REGION].pooler.supabase.com:5432/postgres`); `init_db()` creates all 8 tables automatically on startup.
2. **Backend (Render Docker Web Service using `render.yaml` / `backend/Dockerfile`):**
   Set environment variables in Render Dashboard:
   - Required core: `APP_ENV=production`, `SECRET_KEY` (32+ chars), `DATABASE_URL`, `ALLOWED_ORIGINS=https://<your-vercel-domain>`, `FRONTEND_URL=https://<your-vercel-domain>`, `COOKIE_SAMESITE=lax`, `ENABLE_SEMGREP=false` (recommended on 512 MB Free tier; `true` on >= 2 GB RAM), `PREFER_FAST_PDF=true`.
   - Optional Google OAuth: `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` (with Authorized Redirect URI `https://<your-vercel-domain>/api/auth/google/callback`).
   - Optional Password Reset Email: `SMTP_HOST`, `SMTP_PORT=587`, `SMTP_USER`, `SMTP_PASSWORD`, `EMAIL_FROM` (or `RESEND_API_KEY` + `EMAIL_FROM`).
3. **Frontend (Vercel):** Root directory `frontend`, with [`frontend/vercel.json`](frontend/vercel.json) rewriting `/api/*` to your Render backend URL.

---

## 10. Testing & Benchmarking Evidence

### Automated Test & Static Quality Gates (Verified After Latest Edits)

| Suite | Command | Latest Observed Result |
| --- | --- | --- |
| **Backend Unit & Integration Tests** | `cd backend && .venv\Scripts\python -m pytest -q` | **43 passed** (auth, OAuth PKCE, password reset, security/IDOR, batch scan, analyzers, syntax/typos, verification, reports, persistence) |
| **Backend Linter** | `cd backend && .venv\Scripts\ruff check app tests` | `All checks passed!` |
| **Backend Strict Typecheck** | `cd backend && .venv\Scripts\mypy app` | `Success: no issues found in 68 source files` |
| **Backend Self-SAST** | `cd backend && .venv\Scripts\bandit -r app -ll -q` | Exited `0` (no medium/high issues) |
| **Frontend Typecheck & Lint** | `cd frontend && npx tsc --noEmit && npm run lint` | Passed with `0` errors/warnings |
| **Frontend Component & Unit Tests** | `cd frontend && npx vitest run` | **3 test files, 10 tests passed** |
| **Frontend Production Build** | `cd frontend && npm run build` | Built cleanly (`vite build`) |

### Performance & Live Production Benchmarks

Measured on `samples/vuln_app.py` (17 findings: `3 critical`, `9 high`, `3 medium`, `1 low`, `1 info`):

| Benchmark / Endpoint | Before Optimization | After Optimization | Outcome |
| --- | --- | --- | --- |
| **Local SQLite `POST /api/scans/{id}/fix/approve-all`** | `15.11 s` (`14/14`) | **`0.89 s`** (`16/16 resolved`, `0 failed`) | **~17x faster** via single-pass patch relocation + bulk DB updates |
| **Live `POST /api/scans/{id}/fix/approve-all` (Vercel → Render Free → Supabase)** | `89.33 s` (`502` timeout) | **`12.31 s`** (`200 OK`, `16/16 resolved`) | Zero timeouts, 94% total issues resolved (`1` info advisory open) |
| **Live PDF Export + Download (`POST /reports` + `GET /download`)** | `27.19 s` (`WeasyPrint` on `0.1 vCPU`) | **`5.49 s`** (`38,645` bytes, `201`/`200`) | Fast `fpdf2` executive renderer (`PREFER_FAST_PDF=true`) |
| **Live HTML Export + Download** | — | **`3.97 s`** (`87,425` bytes, `201`/`200`) | Passed cleanly |
| **Live JSON (`2.0`) Export + Download** | — | **`3.80 s`** (`84,281` bytes, `201`/`200`) | Passed cleanly |
| **Live `/api/health` (Warm vs Cold Start)** | — | **`0.88 s`** direct / **`1.70 s`** Vercel proxy (`33.95 s` cold start after Render sleep) | Verified live with Postgres + `bandit` + `ast` ready |
| **Live Auth Capabilities Check** | — | `google_enabled: true`, `email_delivery_mode: "smtp"`, `302` → `accounts.google.com` | Verified live on `https://trustpatch-blond.vercel.app` |

---

## 11. Repository Structure & Scope Notes

```text
trustpatch/
├── backend/
│   ├── app/
│   │   ├── ai/            # Explanation & remediation services + offline templates
│   │   ├── analyzers/     # Bandit, Semgrep, Python AST, multi-lang, syntax/typo checkers
│   │   ├── api/           # FastAPI routers (auth, scans, findings, fixes, reports, audit, health)
│   │   ├── core/          # Security, Argon2id, JWT, PKCE, CSRF/CSP middleware, secret redaction
│   │   ├── db/            # SQLAlchemy 2.0 ORM tables & Postgres/SQLite session management
│   │   ├── domain/        # Enums, schemas, findings model, remediation state machine
│   │   ├── fixes/         # Diff builder, 6-point patch safety, deterministic fix templates, verify
│   │   ├── pipeline/      # Validate → Parse → Detect → Explain → Remediate orchestration
│   │   ├── reports/       # Executive PDF/HTML/JSON report generators
│   │   ├── repositories/  # SQLAlchemy & In-Memory repository implementations
│   │   └── services/      # Scan execution, email delivery, retention & audit helpers
│   ├── tests/             # 43 pytest unit & integration tests
│   └── Dockerfile         # Non-root production container
├── frontend/
│   ├── src/
│   │   ├── api/           # Typed fetch wrapper with cold-start GET retries
│   │   ├── components/    # Monaco editor, Findings, Explain, Diff/Fix, Verify, Report, Explorer
│   │   ├── context/       # Light/Dark theme persistence
│   │   ├── pages/         # AuthPage, ResetPasswordPage, WorkspacePage, HistoryPage
│   │   └── utils/         # Diff alignment & client-side folder/ZIP ingestion
│   └── vercel.json        # Same-origin /api/* rewrite + SPA fallback
├── rules/                 # Custom Semgrep rules (python-security.yml, multi-security.yml)
├── samples/               # Built-in vulnerable & safe demo files
├── docs/                  # Architecture, security, API spec, PRD, and testing docs
├── render.yaml            # Render Web Service specification
└── README.md
```

### Scope & Limitations
TrustPatch relies on static analysis and deterministic rules; it never executes submitted code. Static analysis can miss runtime or complex business-logic vulnerabilities and may still produce occasional false positives. AI explanations and patch proposals are advisory only; detection and final patch verification are strictly deterministic and rule-based.
