# 09 · Detection Rules, Normalisation & Fix Templates

All details below were **tested** against `samples/vuln_app.py` using Bandit 1.9.4 and Semgrep 1.189
(offline, local rules). Results are in section 6.

## 1. Analyzer invocation (exact commands)
```bash
bandit -f json -q <file>                                   # NOTE: exit code 1 when issues exist. NOT an error!
semgrep --config rules/ --metrics=off --disable-version-check --json -q <file>
```
Gotchas learned while testing (the assistant MUST handle these):
1. **Bandit exits with code 1 when it finds issues.** Treat exit 0 and 1 as success; ≥2 = failure.
2. **Semgrep OSS returns `"lines": "requires login"`** — it does not return source text. Always extract the
   snippet yourself from the submitted code using `line`/`end_line`.
3. Semgrep `check_id` is prefixed by the rules folder (`rules.tp-...`). Strip to the last dotted segment.
4. Semgrep needs no network with `--config rules/` + `--metrics=off --disable-version-check`.
5. Bandit gives its own CWE ids; some are unintuitive (B307 `eval` → CWE-78, B201 → CWE-94). **Override with the
   normalisation table below** so the UI is consistent.
6. Bandit B404/B603/B607 (LOW) fire even on safe `subprocess` list-form usage. Map them to `info` ("review") and
   do not count them as failures in verification.

## 2. Normalisation table (rule → title, CWE, severity, category)
| Source rule | Normalised title | CWE | Sev | Category |
|---|---|---|---|---|
| B608 | SQL injection via string-built query | CWE-89 | high | injection |
| B602 / B605 | Command injection (shell=True / os.system) | CWE-78 | critical | injection |
| B307 | Dangerous eval() on dynamic input | CWE-95 | high | injection |
| B102 | exec() of dynamic code | CWE-95 | high | injection |
| B301 / B403 | Unsafe deserialization (pickle) | CWE-502 | high | deserialization |
| B506 | Unsafe YAML load | CWE-502 | high | deserialization |
| B324 | Weak hash (MD5/SHA-1) | CWE-327 | high | crypto |
| B311 | Predictable random for security use | CWE-330 | medium | crypto |
| B105 / B106 / B107 | Hard-coded password | CWE-798 | high | secrets |
| tp-hardcoded-secret | Hard-coded secret / API key | CWE-798 | critical | secrets |
| B501 | TLS certificate verification disabled | CWE-295 | high | crypto/transport |
| B113 | HTTP request without timeout | CWE-400 | low | availability |
| B201 | Flask debug mode enabled | CWE-489 | high | config |
| B104 | Binds to all network interfaces | CWE-605 | medium | config |
| tp-path-traversal-open | Path traversal via user-controlled file path | CWE-22 | high | access |
| tp-flask-template-string-concat | Template/HTML injection (XSS/SSTI) | CWE-79 | high | injection |
| B404 / B603 / B607 | Subprocess usage to review | CWE-78 | info | review |
Anything else: pass through Bandit severity/CWE with generic template.

## 3. Built-in AST checker (`analyzers/ast_checks.py`) — required extras
Uses Python `ast` (never `exec`). Must implement and unit-test:
- `AST-001` f-string/`%`/`.format`/`+` building a string passed to `.execute()`/`.executemany()` (SQLi, even when Bandit misses it) → CWE-89.
- `AST-002` assignment of long string literal (≥ 8 chars) to variable named like `*key|secret|token|password*` (fallback if Semgrep unavailable) → CWE-798.
- `AST-003` `hashlib.sha1/md5` calls (fallback for B324).
- `AST-004` `subprocess.*(..., shell=True)` / `os.system()` (fallback for B602).
- `AST-005` bare `except:` swallowing errors in security-sensitive function → info (CWE-390), optional.
Purpose: guarantees detection even if Semgrep or Bandit is unavailable on the demo machine.

## 4. De-duplication
Group by `(cwe, line)`; keep highest severity; merge `source_tool` list (e.g. `bandit+ast`); keep all rule ids in `evidence`.

## 5. Fix templates (deterministic, offline-safe) — `fixes/templates.py`
Each template: `matches(finding, ast_node) -> bool`, `apply(source_lines, finding) -> Replacement(lines, extra_imports, reasoning[])`.
| Rule | Before → After | Reasoning shown to user |
|---|---|---|
| Hard-coded secret/password | `API_KEY = "sk_live..."` → `API_KEY = os.environ.get("API_KEY", "")` (+`import os`) | Secrets in source leak via git/sharing; env vars keep them out of code and rotateable |
| SQL injection | `q = f"...'{x}'"; cur.execute(q)` → `cur.execute("... = ?", (x,))` (`%s` for psycopg/MySQL drivers) | Parameters are sent separately so input can never become SQL |
| shell=True / string cmd | `subprocess.check_output("ping -c 1 " + h, shell=True)` → `subprocess.check_output(["ping","-c","1",h], shell=False)` | Without a shell, metacharacters like `;` are plain text |
| eval | `eval(x)` → `ast.literal_eval(x)` (+`import ast`) | literal_eval only accepts literals, never executes code |
| pickle.loads | → `json.loads(...)` (+`import json`), note data-format change | Pickle runs code during load; JSON is data only |
| yaml.load | `yaml.load(x)` → `yaml.safe_load(x)` | safe_load blocks arbitrary object construction |
| MD5/SHA1 password | → `hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 600000)`; recommend argon2/bcrypt with salt | Fast hashes are brute-forced; slow salted KDF raises attacker cost |
| random for tokens | `random.randint(...)` → `secrets.token_urlsafe(32)` (+`import secrets`) | `random` is predictable; `secrets` uses the OS CSPRNG |
| verify=False | remove arg / `verify=True`, add `timeout=10` | Without verification anyone on the network can impersonate the server |
| debug=True / 0.0.0.0 | → `debug=False`, `host="127.0.0.1"` | Debug console allows code execution; bind only where needed |
| path traversal | `open("/base/" + name)` → `open(os.path.join("/base", os.path.basename(name)))` | basename strips `../` so users stay in the folder |
| template string concat | `render_template_string("<h1>"+n+"</h1>")` → `render_template_string("<h1>{{ name }}</h1>", name=n)` | Jinja auto-escapes variables; concatenation lets input become template code |
| missing timeout | add `timeout=10` | Prevents hanging workers (availability) |

## 6. Verified experiment results (use as acceptance tests)
Scan of `samples/vuln_app.py` (before):
- **Bandit (14 raw results):** B403, B404, B105 (L16), B608 (L28), B602 (L36), B307 (L42), B301 (L48), B506 (L54), B324 (L59), B311 (L63), B501+B113 (L82), B201+B104 (L86).
- **Semgrep custom rules (4):** tp-hardcoded-secret (L15, L16), tp-path-traversal-open (L69), tp-flask-template-string-concat (L76).
- **Union covers CWE:** 89, 78, 95, 502, 327, 330, 798, 295, 400, 489, 605, 22, 79 → **13 classes** (≥ 8 required).
Scan of `samples/safe_app.py`: Bandit only B404/B603/B607 **LOW** (→ info); Semgrep 0 → **0 high/critical** ✔.

Verification experiment: all template fixes applied to the sample → patched file `ast.parse`s ✔ →
Bandit leaves only B404/B603/B607 (LOW, info) and Semgrep returns **0** → every real finding **Resolved** ✔.
Bad patch (`eval` → `exec`): Bandit B307 disappears but **B102 (MEDIUM) appears** → verdict `new_issue_introduced` ✔.

## 7. Severity & confidence policy
Use normalised severity from the table (not raw tool values). Confidence = tool confidence; Semgrep metadata `confidence`.
Findings with `confidence=low` and `severity<=medium` are shown with a "Needs review" tag. Sort order: severity desc, then line asc.

## 8. Extending to JavaScript (P2)
`JavaScriptAdapter`: ESLint with `eslint-plugin-security` + Semgrep JS rules (`eval`, `innerHTML`, `child_process.exec` with concat, hard-coded secrets, `Math.random` for tokens). Same normalised schema; fixes via templates.
