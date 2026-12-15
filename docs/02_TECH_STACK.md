# 02 · Technology Stack (final choices + reasoning)

The deck's stack is confirmed with a few prototype-hardening decisions.

## Languages
| Layer | Language | Why |
|---|---|---|
| Backend | **Python 3.11+** | Same ecosystem as Bandit/Semgrep; analyzers are Python tools; fastest to build correctly |
| Frontend | **TypeScript (strict)** | Type-safe UI, fewer runtime bugs |
| Rules | **YAML** (Semgrep rules) | Declarative, auditable |
| Infra | Dockerfile, docker-compose, Makefile | Reproducible sandbox |

## Backend
| Concern | Choice | Notes |
|---|---|---|
| Web framework | **FastAPI** (≥0.110) + **Uvicorn** | Async, auto OpenAPI docs (great for judges) |
| Models/validation | **Pydantic v2** | Strict schemas for API, findings, LLM output |
| ORM / DB | **SQLAlchemy 2.0** + **SQLite** (prototype), PostgreSQL-ready | Repository pattern hides DB |
| Migrations | **Alembic** (or `create_all` for prototype, note in DECISIONS) | |
| Auth | **argon2-cffi** (password hashing), **PyJWT** | httpOnly cookie, SameSite=Lax/Strict |
| Rate limiting | **slowapi** | Per-IP and per-user |
| Static analysis | **Bandit** (≥1.7), **Semgrep** (≥1.60, local rules, offline), **built-in `ast` checker** | Strategy pattern |
| Patch handling | **`difflib`** + **`unidiff`** | Create/apply unified diffs safely |
| AI client | **httpx** to provider REST API (Anthropic / OpenAI / Gemini) behind `LLMProvider` interface | Provider swappable by config |
| Reports | **Jinja2** → HTML, **WeasyPrint** → PDF | Self-contained, no external assets |
| Background jobs | **FastAPI BackgroundTasks** + `asyncio` semaphore (prototype); note Celery/RQ+Redis for scale | |
| Subprocess isolation | `asyncio.create_subprocess_exec` (no shell), timeouts, tmp dir, resource limits (`resource.setrlimit`) | Analyzer processes only, never user code |
| Logging | **structlog** or std logging JSON; **no code content in logs** | |
| Testing | **pytest**, **pytest-asyncio**, **httpx TestClient**, **coverage** | |
| Lint/type/sec | **ruff**, **mypy**, **bandit** on TrustPatch's own code, **pip-audit** | Dogfooding = great demo point |

## Frontend
| Concern | Choice |
|---|---|
| Framework | **React 18** + **Vite** |
| Language | **TypeScript** strict |
| Editor | **@monaco-editor/react** (line decorations for findings) |
| Styling | **Tailwind CSS** |
| Data fetching | **TanStack Query** |
| Routing | **React Router** |
| Charts | **Recharts** (severity donut/bars) |
| Diff view | **react-diff-viewer-continued** or Monaco DiffEditor |
| Icons | **lucide-react** |
| Testing | **Vitest** + **React Testing Library**; optional **Playwright** E2E for the demo path |

## AI provider (all optional)
`LLM_PROVIDER` = `none | anthropic | openai | gemini`. Default `none` → deterministic templates.
Use temperature ≤ 0.2, JSON-only output, max tokens bounded, strict Pydantic validation, 30 s timeout.

## Why not other languages?
- Go/Rust/Java for backend: analyzers and AST tooling are Python-native; extra glue = extra bugs.
- Node backend: would split the analysis ecosystem; Python wins for security tooling.
- Next.js: SSR unnecessary; Vite SPA is simpler to demo and Dockerise.

## Pin versions
Pin all dependencies in `requirements.txt` (with hashes if time) and `package-lock.json`.
Run `pip-audit` and `npm audit` before demo and show results (security hygiene).

## Version baseline
Python 3.11 · Node 20 LTS · React 18 · FastAPI latest stable · Pydantic 2 · SQLAlchemy 2 · Tailwind 3.
