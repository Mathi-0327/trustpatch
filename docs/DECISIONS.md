# Decisions log

- **2026-12-12 · SQLite schema init (`Base.metadata.create_all`) instead of Alembic migrations**
  - *Reason:* Prototype uses SQLite (`trustpatch.db`) with a clean Repository abstraction (`app/repositories/base.py`) so switching to PostgreSQL + Alembic later requires zero domain/API changes.
  - *Alternatives:* Alembic migration scripts from day one.

- **2026-12-12 · Cross-platform dependency split (`requirements.txt` + `requirements-linux.txt`)**
  - *Reason:* Native Windows with Python 3.14 cannot build `pydantic-core==2.27.2` from source or install Linux-only Semgrep/GTK WeasyPrint DLLs cleanly. `backend/requirements.txt` pins Python 3.11–3.14 compatible wheels (`fastapi==0.168.0`, `pydantic==2.14.4`, `bandit==1.9.4`, etc.), while `backend/requirements-linux.txt` adds `semgrep==1.118.0` and `weasyprint==64.1` for the Linux Docker image (`backend/Dockerfile`).
  - *Fallbacks:* On native Windows without Semgrep, `AstAnalyzer` (`AST-001`..`AST-014`) + `BanditAnalyzer` still detect all 13 CWE classes in `samples/vuln_app.py`. When WeasyPrint native GTK libraries are absent on Windows, `render_pdf_report()` falls back to a pure-Python PDF 1.4 summary generator while Linux Docker uses WeasyPrint with `_blocked_url_fetcher`.

- **2026-12-12 · POSIX `resource.setrlimit` guarded by `sys.platform != "win32"`**
  - *Reason:* Windows Python does not provide `resource.setrlimit`. Linux/Docker enforces `RLIMIT_CPU=30`, `RLIMIT_AS=512MB`, and `RLIMIT_FSIZE=5MB` via `preexec_fn`, while Windows still enforces wall-clock timeouts, `0o700` temp dirs, scrubbed env, and process kill on timeout.

- **2026-12-12 · Docker Compose backend build context set to repository root**
  - *Reason:* `backend/Dockerfile` needs `rules/` and `samples/` from the repo root copied into `/app/rules` and `/app/samples` so the container runs self-contained with `read_only: true`.

- **2026-12-12 · Monaco DiffEditor replaced with custom React side-by-side `DiffViewer`**
  - *Reason:* Rendering diffs as plain escaped React text nodes eliminates any HTML/XSS risk and works cleanly in both browser and Vitest JSDOM tests while keeping Monaco Editor for the main source/patched-copy code pane.

- **2026-12-12 · Multi-language static analysis & remediation (`auto`, JS/TS, Java, Go, C/C++, C#, PHP, Ruby, Rust, SQL, Shell, YAML, Generic)**
  - *Reason:* User requested support for all programming languages rather than Python alone. Added `LanguageSpec` registry (`app/analyzers/languages.py`), offline deterministic `GenericPatternAnalyzer` (`app/analyzers/multi_lang.py`), `rules/multi-security.yml` for Semgrep, multi-language fix templates (`app/fixes/multi_lang_templates.py`), language-aware patch verification (`app/fixes/patcher.py`), and a workspace language picker + file upload auto-detection in `CodeEditorPane.tsx`. Python remains backed by Bandit + Semgrep + `AstAnalyzer` with full `ast.parse` verification.

- **2026-12-12 · Live syntax/code-error analyzer (`SyntaxAndErrorAnalyzer`), deterministic error fixes, corrected code download, and `fpdf2` multi-page PDF reports**
  - *Reason:* User requested catching all syntax/code errors (missing/mismatched/extra brackets `()[]{}`, unclosed strings, misspelled keywords/typos, indentation errors, undefined names, unreachable code) live while editing, explaining and fixing them into verified corrected code downloadable in the original extension (`GET /api/scans/{id}/download`), and structured multi-page PDF/HTML reports. Added `SyntaxAndErrorAnalyzer` (`ERR-*`), `propose_syntax_error_fix`, partial-syntax verification gating (`VerificationService` permits fixing an early `ERR-*` error even when parsing deeper uncovers downstream errors), `POST /api/scans/check` live endpoint, and `_TrustPatchPdf` (`fpdf2`) fallback replacing the single-page raw PDF 1.4 stub on Windows.
