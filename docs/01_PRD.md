# 01 · Product Requirements Document (PRD)

## 1. Users & personas
| Persona | Need | Key quote |
|---|---|---|
| Student / hackathon dev (Riya) | Ship fast with little security training | "I don't know what CWE-89 means." |
| Startup dev (Arjun) | No security engineer on team | "Is the AI code I pasted safe?" |
| AI-assistant user (Meera) | Trust generated code | "It runs, but is it secure?" |
| Educator (Prof. Rao) | Teach secure coding with real examples | "Show students why, not just what." |

## 2. Goals / Non-goals
**Goals:** make findings understandable, make fixes safe and reviewable, prove fixes work.
**Non-goals:** replace a full AppSec program, run code, guarantee zero vulnerabilities.

## 3. Priority legend
P0 = must work in demo · P1 = should · P2 = nice to have

## 4. Functional requirements

### FR-1 Code input (P0)
- Monaco editor to paste code; file upload (`.py`, later `.js`); language picker (allow-list: python; js P2).
- Client + server validation: max 200 KB, UTF-8 only, no NUL bytes, extension allow-list.
- Load sample button (pre-loaded vulnerable samples).
- **Acceptance:** oversized/binary/wrong-type input is rejected with a clear message and HTTP 4xx; no crash.

### FR-2 Smart Code Scanner (P0)
- Runs Bandit + Semgrep (local rules) + built-in AST checker on the submitted code **without executing it**.
- Merges, de-duplicates (same CWE + same line), normalises to the finding schema (doc 06).
- Detects at minimum: SQL injection, command injection, hard-coded secrets, weak hashing (MD5/SHA1),
  unsafe deserialization (pickle/yaml.load), `eval/exec`, insecure randomness for tokens,
  path traversal, `debug=True`, disabled TLS verification, XSS via unescaped template output
  (Flask `render_template_string`/`Markup`).
- **Acceptance:** `samples/vuln_app.py` yields ≥ 12 findings covering ≥ 8 CWE classes; `samples/safe_app.py` yields 0 high/critical.

### FR-3 AI Vulnerability Explainer (P0)
- For each finding: `what`, `why_it_matters`, `how_it_could_be_exploited` (conceptual, no weaponised payloads), `how_to_fix`, anchored to exact line.
- Source labelled `ai` or `template`.
- **Acceptance:** works with no API key (template), better with key; output validated against JSON schema; invalid LLM output falls back to template.

### FR-4 Human Impact Analyzer (P0)
- Per finding: `who_is_affected` (users / accounts / money / infrastructure), `impact_level`, one-sentence story.
- **Acceptance:** every finding shows a non-empty impact card.

### FR-5 Secure Code Suggestions (P0)
- Minimal unified diff + per-change reasoning, labelled AI-suggested or Template fix.
- Patch must: apply cleanly, parse (`ast.parse`), change only necessary lines (< 40% of file).
- **Acceptance:** ≥ 6 vulnerability classes have working template fixes (doc 09) so demo is offline-safe.

### FR-6 Fix Verification (P0)
- Developer clicks **Approve & Apply** → patch applied to a *copy* → same analyzers re-run.
- Per original finding: `Resolved | Still open`. Also list `New issue introduced` findings.
- State machine: Detected → Explained → Fix proposed → Approved → Verified (or back to Explained on failure).
- **Acceptance:** a deliberately bad patch (adds `eval`) is flagged as *New issue introduced*.

### FR-7 Security Report Generator (P0)
- Export HTML (always), PDF (WeasyPrint), JSON.
- Contents: summary, severity chart, each finding with explanation, impact, diff, verification status,
  scope & limitations, scan metadata (hash of code, timestamp, tool versions).
- **Acceptance:** report opens offline, no external assets.

### FR-8 Auth & history (P1)
- Register/login (Argon2id hashed passwords), JWT in httpOnly+SameSite cookie, per-user scans only.
- **Acceptance:** user A cannot fetch user B's scan (returns 404).

### FR-9 Dashboard (P0)
- Severity counts, findings table (severity, rule, CWE, line, status), filters, click-to-jump in editor, line highlighting.

### FR-10 Audit log (P1)
- Append-only log of scan created, fix approved, report exported, login events.

### FR-11 Rescan-all / re-apply (P1) · FR-12 JS support (P2) · FR-13 zip upload (P2) · FR-14 dependency scan via pip-audit (P2)

## 5. Non-functional requirements
| ID | Requirement |
|---|---|
| NFR-1 | Scan of a 500-line file returns in ≤ 15 s (analyzers run in parallel) |
| NFR-2 | UI never blocks; scan runs as background job; progress via polling (SSE optional) |
| NFR-3 | Works offline; LLM failure never breaks flow |
| NFR-4 | No submitted code ever executed |
| NFR-5 | WCAG AA contrast, keyboard navigable, responsive ≥ 1024 px (mobile best-effort) |
| NFR-6 | Backend test coverage ≥ 70% on core services; all P0 acceptance tests automated |
| NFR-7 | One-command run: `docker compose up` or `make dev` |

## 6. User stories (with acceptance)
1. *As a developer I paste code and see risky lines highlighted within seconds.*
2. *As a beginner I read why a finding matters in plain words and who could be harmed.*
3. *As a developer I review a diff with reasoning before anything changes.*
4. *As a developer I apply the fix and see proof the issue is gone.*
5. *As a team lead I export a report showing what changed and what remains.*
6. *As an educator I load a sample and walk students through the loop.*

## 7. Metrics shown in demo
Findings by severity · % resolved after fixes · time from paste to verified fix · number of CWE classes covered.

## 8. Risks
| Risk | Mitigation |
|---|---|
| LLM hallucination | LLM never detects; schema-validated; template fallback; patch must parse and re-scan |
| Demo network failure | Offline templates; samples pre-bundled |
| Semgrep install/rule download issues | Local rules in `rules/`; `--metrics=off`, `--disable-version-check`; Bandit + AST checker still work |
| False positives | Show confidence; allow "Mark as false positive" (P1) |
| Prompt injection via code comments | Treat code as untrusted data; delimiters; output schema; no tool use (doc 08) |
