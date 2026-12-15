# AGENTS.md — Permanent rules for any coding assistant on TrustPatch

You are building **TrustPatch**, a security product. Correctness and security outrank speed and polish.

## Golden rules
1. **Never execute submitted code.** No `exec`, `eval`, `subprocess` on user code, no imports of it.
   Only parse it as text/AST and pass the file path to static analyzers.
2. **Rules detect, AI explains.** The LLM must never decide whether something is vulnerable.
   Findings come only from Semgrep / Bandit / the built-in AST checker.
3. **Everything must work offline.** If no LLM key is set or the LLM fails, use deterministic
   template explanations and fix templates (see `docs/08_AI_INTEGRATION.md`). Demo must never break.
4. **Verify every fix.** A patch is only "Verified" after the same analyzers re-run on a patched copy
   and the original finding is gone. Also reject patches that do not parse.
5. **No hard-coded secrets.** Config via environment variables. Provide `.env.example` only.
6. **Redact secrets before any LLM call** (see `docs/07_SECURITY.md`).
7. **Typed everywhere:** Pydantic models on the backend, TypeScript strict mode on the frontend.
8. **Follow the docs.** If the docs and your instinct conflict, the docs win. If the docs are silent,
   choose the simplest secure option and note it in `docs/DECISIONS.md`.

## Working style
- Build in the phases of `docs/10_IMPLEMENTATION_PLAN.md`. Finish and test one phase before the next.
- After each phase: run the tests, run the app, and report what works and what does not. Be honest.
- Do not invent features outside `docs/01_PRD.md` P0/P1 until all P0 items pass.
- Small commits with clear messages. Keep functions short and documented.
- Never claim something works without running it.

## Definition of Done for any task
Code written → linted → unit tested → manually run → security checklist item ticked → docs updated.
