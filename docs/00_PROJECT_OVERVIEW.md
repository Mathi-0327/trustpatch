# 00 · Project Overview

## Identity
- **Product:** TrustPatch — AI-Assisted Secure Code Intelligence Platform
- **Team:** CodeStorm (Mummaneni Chethana, Mathiyazhagan M)
- **Event:** Acttrident AI Hackathon 2026 · Track: Secure SDLC
- **Tagline:** "AI Can Write Your Code. TrustPatch Helps Make It Safe."
- **Loop:** Detect → Explain → Fix → Verify

## Problem (from the deck)
1. Speed outpaces review: AI writes code in seconds, review lags.
2. Plausible is not secure: generated code runs but hides injection, secrets, weak crypto.
3. Alerts speak in jargon: rule IDs and CWE codes do not tell developers why it matters.
4. Fixes go unverified: patches are applied without confirming the weakness is gone.

**The gap:** tools tell developers WHAT is wrong. They need WHY it matters, HOW to fix it safely,
and PROOF it is fixed.

## Solution
Six-step loop: **Scan → Explain → Show impact → Suggest fix → Verify → Report.**
Explainable (plain language) · Actionable (reviewable diffs) · Verifiable (re-scan proof).

## Core design principle
> **Rules detect, AI explains.** The language model never decides what is vulnerable.

## Honesty principle (important for judges)
The deck states "no implementation results are claimed". The prototype must therefore:
- Show only real scan results, never fake or hard-coded findings.
- Label AI output as "AI-suggested" and template output as "Template-generated".
- Never claim a finding is fixed unless re-scan proves it.
- Be transparent about limits (static analysis cannot catch everything). The report includes a
  "Scope & limitations" section.

## Prototype scope

### In scope (MVP, must work)
- Language: **Python** (MVP target per deck). JavaScript is a stretch (P2) via ESLint-security/Semgrep.
- Paste or upload a single `.py` file (and optionally a `.zip` of a few files — P2).
- Detection with Bandit + Semgrep (local rules) + built-in AST checks.
- Normalised finding schema, severity, CWE, line, snippet.
- AI/template explanation + human-impact narrative per finding.
- Secure fix as a unified diff with reasoning; developer approves.
- Verification on a patched copy: Resolved / Still open / New issue introduced.
- Findings dashboard, diff view, finding status timeline.
- Report export (HTML always, PDF via WeasyPrint, JSON).
- Auth (register/login), per-user scan history.
- Dockerised, runs with one command.

### Out of scope (explicitly; mention as roadmap)
- Executing code, dynamic analysis, DAST, fuzzing.
- Languages beyond Python/JS, IDE plugins, CI/CD integration (roadmap slide).
- Dependency/SCA scanning (roadmap; optional P2 via `pip-audit`).

## Success criteria for the hackathon
1. Live demo of the full loop on a vulnerable sample in under 3 minutes with zero failures.
2. At least 8 distinct vulnerability classes detected correctly on `samples/`.
3. At least 6 fixes verified as **Resolved** by re-scan, and one demo of **New issue introduced**
   being caught (shows verification is real, not theatre).
4. Works with the internet off (template fallback).
5. Visible security posture: sandbox, redaction, validation, auth, audit log.
