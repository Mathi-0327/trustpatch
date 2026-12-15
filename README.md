# TrustPatch — AI-Assisted Secure Code Intelligence Platform

**Team CodeStorm · Acttrident AI Hackathon 2026 · Track: Secure SDLC**
*"AI Can Write Your Code. TrustPatch Helps Make It Safe."*

TrustPatch closes the secure-coding loop: **Detect → Explain → Fix → Verify → Report**.

- **Rules detect:** Deterministic static analysis (Bandit + Semgrep with local rules + Python AST + multi-language pattern engine) scans code without ever executing it — supporting Python, JavaScript, TypeScript, Java, Go, C/C++, C#, PHP, Ruby, Rust, SQL, Shell, YAML/Config, and auto-detect.
- **AI explains:** Plain-language explanations, human-impact stories, and minimal diffs with secrets redacted before any LLM call (`LLM_PROVIDER=none` offline deterministic templates by default).
- **Verification proves:** Approved patches apply to a copy of the code, re-run the same analyzers, and compare AST/code fingerprints to prove each finding is **Resolved**, **Still open**, or caught introducing a **New issue**.

## Architecture

```text
Browser (React 18 + TS + Monaco + Tailwind)
   │  REST + JSON, httpOnly cookie (tp_session), X-Requested-With CSRF header
   ▼
FastAPI API Gateway (Body limit · Security Headers/CSP · Rate limit · Argon2id Auth)
   │
   ▼
Pipeline: Validate → Parse (AST) → Detect (Bandit + Semgrep + AST) → Explain → Remediate
   │                                                                        │
   ├─ Verification Service (patch copy → re-scan → fingerprint diff) ───────┘
   └─ Report Generator (Jinja2 HTML · WeasyPrint PDF · JSON)
```

## Quick Start (3 Commands)

### Option A — Local Development (Backend + Frontend)
1. **Backend:**
   ```bash
   cd backend
   .venv\Scripts\python -m pip install -r requirements.txt
   .venv\Scripts\python -m app.seed
   .venv\Scripts\python -m uvicorn app.main:app --reload --port 8000
   ```
2. **Frontend (new terminal):**
   ```bash
   cd frontend
   npm install
   npm run dev
   ```
3. Open **http://localhost:5173** and click **Try demo sample (no signup required)** (works 100% offline with `LLM_PROVIDER=none`).

### Option B — Docker Compose (Linux Containers with Semgrep + WeasyPrint)
```bash
cp .env.example .env
docker compose up --build
```

## CLI Usage
```bash
cd backend
python -m app.cli scan ../samples/vuln_app.py
python -m app.cli fix ../samples/vuln_app.py
python -m app.cli verify ../samples/vuln_app.py
```

## Verification & Quality Commands
- `cd backend && pytest -v --cov=app --cov-fail-under=70`
- `cd backend && ruff check app tests && mypy app && bandit -r app -ll`
- `cd frontend && npx tsc --noEmit && npm run lint && npx vitest run && npm run build`

## Scope & Limitations
TrustPatch relies on static analysis and deterministic rules; it never executes submitted code. Static analysis can miss business-logic or runtime flaws and may produce false positives. AI explanations and patch suggestions are advisory only; detection and verification are deterministic and rule-based.
