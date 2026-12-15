# 12 · Hackathon-Winning Demo & Pitch Playbook

## 1. What judges score (typical) → how TrustPatch answers
| Criterion | Our evidence |
|---|---|
| Problem relevance | AI-generated code is shipped unreviewed; alerts are jargon |
| Innovation | Explain + human impact + **verification loop**; rules detect / AI explains |
| Technical depth | Strategy/Factory/Pipeline/Repository, sandboxed analyzers, fingerprint-based verification |
| Working prototype | Live loop, offline-capable, real analyzers |
| Security rigor | Never executes code, redaction, prompt-injection tests, self-scan, hardened container |
| Impact / scalability | LanguageAdapter, queue + stateless API, roadmap (CI, IDE, JS/Java) |
| Presentation | 3-minute story with a villain (SQLi) and proof |

## 2. 3-minute live demo script
**0:00 Hook (15 s)** "An AI assistant wrote this Flask app in 10 seconds. It runs perfectly. Is it safe?" Paste `vuln_app.py`.
**0:15 Scan (20 s)** Click Scan → findings light up in the editor; dashboard: "14 findings, 13 weakness classes".
**0:35 Explain (35 s)** Open SQL injection: plain-language card + human-impact card: "Anyone who can type into this search box could read every user's data." Contrast with the raw alert `B608 / CWE-89`.
**1:10 Fix (30 s)** Show diff + reasoning. "AI suggests, *we* review." Click **Approve & apply to a copy**.
**1:40 Verify (30 s)** Result card: ✅ Resolved with proof (rule absent in re-scan, hashes before/after).
**2:10 Honesty moment (30 s)** Apply the bad `eval→exec` patch → 🆕 **New issue introduced**. "Verification isn't theatre; it catches bad AI fixes too."
**2:40 Report + close (20 s)** Export PDF. "Rules detect. AI explains. Verification proves. TrustPatch: AI can write your code — we help make it safe."

## 3. Backup plan
- Pre-recorded 2-minute video. · `LLM_PROVIDER=none` default for the stage (deterministic, offline). Show AI mode only if network is confirmed.
- Pre-seeded history with a completed scan. · Second browser tab already logged in.

## 4. Slide additions (for the final deck)
Replace "no implementation results are claimed" with a **Results** slide using only real measured numbers: findings detected, classes covered, fixes verified, scan time, tests passed, self-scan result. Add a **Live demo QR/URL** and a **Roadmap** slide (JS/Java, CI/CD GitHub Action, IDE plugin, SCA, team dashboards). Never state a number you did not measure.

## 5. Judge Q&A prep
| Question | Answer |
|---|---|
| Does the AI decide what's vulnerable? | No. Semgrep/Bandit/AST detect; AI only explains and suggests. Fewer hallucinated findings. |
| What if AI's fix is wrong or malicious? | Patch checks, human approval, and re-scan; bad patches are flagged (we demo it). |
| Do you run user code? | Never. Static analysis only, in resource-limited, read-only containers. |
| What about secrets in code sent to the LLM? | Redacted before any call; unit-tested; LLM optional entirely. |
| How is this different from Copilot/Snyk/SonarQube? | Detection tools stop at "what"; assistants don't verify. We close the loop: why, how, proof. |
| False positives/negatives? | Shown with confidence, "needs review"; report states limitations; static analysis isn't a pen test. |
| Is the tool itself secure? | Threat model of 20 threats, 12 automated security tests, self-scan, pip-audit. |
| Scalability? | Stateless API + job queue; adapter interface adds languages; swap analyzers/LLM via config. |
| Business model? | Free for students/educators; team plan with CI integration and dashboards. |
| Why Python-first? | Most AI-generated code and the strongest analyzer ecosystem; adapters extend it. |

## 6. Storytelling tips
One protagonist (Riya, a first-year student). One before/after line. Show the *proof* screen big. Avoid listing every feature; show the loop.
