# 03 · System Architecture

## 1. High-level components
```
 Browser (React+TS+Monaco)
    │  HTTPS / REST+JSON, httpOnly cookie
    ▼
 API Gateway layer (FastAPI): auth · rate limit · CORS · security headers · input validator
    │
    ▼
 Scan Orchestrator (Pipeline over one ScanContext)
    ├─ Validate → Parse → Detect → Explain → Remediate → Verify → Report
    │
    ├─ Analysis Engine (sandboxed subprocesses)  ← Strategy: Bandit | Semgrep | AST checker
    │        ▲ LanguageAdapterFactory chooses analyzers+parser per language
    ├─ AI Explanation Module: PromptBuilder(redacted) → LLMProvider → OutputValidator(schema) → fallback Templates
    ├─ Verification Service: patched COPY → same analyzers → diff of findings
    └─ Report Generator: Jinja2 → HTML → WeasyPrint PDF
    │
    ▼
 Repository layer (interfaces) → SQLite/PostgreSQL · Artifact store (patched copies, exports)
```

## 2. Pipeline (stages share one `ScanContext`)
| Stage | Input | Output | Failure behaviour |
|---|---|---|---|
| 1 Validate | raw code, language, filename | sanitized text + metadata | reject 4xx |
| 2 Preprocess | text | normalised UTF-8, LF newlines, AST (python `ast`), scan units | syntax error → still run text-based rules, report "could not parse" finding at info level |
| 3 Detect | file in temp dir | list[Finding] (normalised) | one analyzer fails → others continue, warning recorded |
| 4 Explain | findings + snippets | Explanation + Impact per finding | LLM fail → templates |
| 5 Remediate | finding + snippet | FixProposal (diff, reasoning) | LLM/templates fail → "manual fix guidance" only |
| 6 Verify | original code + approved patch | VerificationResult | patch invalid → reject, finding stays Open |
| 7 Report | all of above | HTML/PDF/JSON | PDF fail → HTML still available |

## 3. Design patterns (from deck, with concrete classes)
- **Strategy** — `Analyzer` ABC with `BanditAnalyzer`, `SemgrepAnalyzer`, `AstAnalyzer` (+ `EslintAnalyzer` P2). Method: `async def analyze(file: Path, ctx) -> list[RawFinding]`.
- **Factory** — `LanguageAdapterFactory.for_language("python")` returns `LanguageAdapter(parser, analyzers, fix_templates)`.
- **Pipeline** — `Stage` ABC with `async run(ctx: ScanContext) -> ScanContext`; `Pipeline([Validate(), Parse(), Detect(), ...])`.
- **Repository** — `ScanRepository`, `FindingRepository`, `FixRepository`, `UserRepository`, `AuditRepository` (ABCs) with `Sql*` and `InMemory*` implementations.
- **Provider/Adapter** — `LLMProvider` ABC with `NoneProvider` (templates), `AnthropicProvider`, `OpenAIProvider`, `GeminiProvider`.

## 4. Repository layout to generate
```
trustpatch/
├─ AGENTS.md  README.md  Makefile  docker-compose.yml  .env.example  docs/  samples/  rules/
├─ backend/
│  ├─ Dockerfile  requirements.txt  pyproject.toml
│  ├─ app/
│  │  ├─ main.py                 # app factory, middleware, routers
│  │  ├─ config.py               # pydantic-settings
│  │  ├─ api/ (auth.py scans.py findings.py fixes.py reports.py health.py deps.py)
│  │  ├─ core/ (security.py rate_limit.py logging.py errors.py)
│  │  ├─ domain/ (models.py enums.py schemas.py state_machine.py)
│  │  ├─ pipeline/ (context.py stages.py pipeline.py)
│  │  ├─ analyzers/ (base.py bandit.py semgrep.py ast_checks.py runner.py factory.py normalise.py)
│  │  ├─ ai/ (provider.py prompts.py validator.py templates.py redact.py explain.py remediate.py)
│  │  ├─ fixes/ (templates.py patcher.py verify.py)
│  │  ├─ reports/ (generator.py templates/report.html.j2)
│  │  ├─ repositories/ (base.py sql.py memory.py)
│  │  └─ db/ (session.py tables.py)
│  └─ tests/ (unit/ integration/ fixtures/)
└─ frontend/
   ├─ Dockerfile  package.json  vite.config.ts  tailwind.config.ts  tsconfig.json
   └─ src/ (main.tsx App.tsx api/ components/ pages/ hooks/ types/ styles/)
```

## 5. Sequence: full loop
1. `POST /api/scans` (code) → 202 + `scan_id`; job starts.
2. Pipeline: validate → parse → detect → explain+impact → proposed fixes (all stored).
3. UI polls `GET /api/scans/{id}` until `status=completed`; shows dashboard.
4. User opens a finding → sees explanation, impact, diff.
5. `POST /api/findings/{id}/fix/approve` → patch applied to **copy** → `verify` stage runs → result stored.
6. UI shows Resolved / Still open / New issue introduced; status timeline advances.
7. `POST /api/scans/{id}/reports` → HTML/PDF/JSON available to download.

## 6. Concurrency & scale notes
- Analyzer subprocesses run in parallel (`asyncio.gather`) with a global semaphore (max 4).
- API is stateless; state in DB; jobs can move to Redis/RQ → horizontal scale (mention in pitch).
- Swap analyzer or LLM through config only.

## 7. Error handling contract
All errors return `{"error": {"code": "...", "message": "...", "request_id": "..."}}`. Never leak stack traces or file paths.
