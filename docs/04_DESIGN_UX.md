# 04 · Design & UX Specification

## 1. Design principles
1. **Calm, trustworthy, security-grade.** Dark theme default (light optional), generous spacing.
2. **Plain words first, jargon second.** Show explanation before CWE/rule IDs (IDs appear as small chips).
3. **Developer stays in control.** Nothing changes without explicit Approve.
4. **Proof over promises.** Verification result is the visual hero.

## 2. Design tokens
| Token | Value |
|---|---|
| Background | `#0B1220` (dark) / `#F8FAFC` (light) |
| Surface | `#111A2E` / `#FFFFFF` |
| Border | `#22304D` / `#E2E8F0` |
| Primary (trust blue) | `#3B82F6` |
| Accent (verified teal) | `#14B8A6` |
| Critical | `#EF4444` · High `#F97316` · Medium `#EAB308` · Low `#38BDF8` · Info `#94A3B8` |
| Success | `#22C55E` |
| Font UI | Inter · Code: JetBrains Mono |
| Radius | 12px cards, 8px buttons |
| Never rely on colour alone | severity has icon + text label |

## 3. Screens
### S1 Landing / Login
Tagline, 4-step Detect·Explain·Fix·Verify graphic, Login/Register, "Try demo sample" (guest demo mode is allowed with a locked-down demo account).

### S2 Scan workspace (main)
Layout: **left** Monaco editor (60%) · **right** panel (40%) with tabs.
- Top bar: language picker, Upload, **Load sample ▾**, **Scan** button, scan status chip.
- Editor: red/orange gutter markers + line highlights per severity; hover tooltip = one-line summary; click marker selects finding.
- Right panel tabs: **Findings** | **Explain** | **Fix** | **Verify** | **Report**.
- Empty state: "Paste code or load a sample to start."

### S3 Findings tab
Severity summary strip (counts), filter chips (severity, status), table: severity icon · title (plain-language) · line · CWE chip · status pill. Click → selects finding & jumps editor to line.

### S4 Explain tab (per finding)
Cards in order:
1. **What is wrong** (plain language + exact line snippet)
2. **Why it matters**
3. **Who could be harmed** (Human Impact card with icons: users / accounts / money / infrastructure and impact level)
4. **How an attacker might abuse it** (conceptual, no weaponised payload)
5. Source badge: `AI-explained` or `Template`; technical details collapsible (rule id, CWE link, confidence).

### S5 Fix tab
Side-by-side diff (before/after). Reasoning bullets per changed hunk. Buttons: **Approve & Apply (to a copy)**, **Reject**, **Regenerate**. Badge: `AI-suggested` or `Template fix`. Warning banner: "Review before applying."

### S6 Verify tab
Big result card with animation:
- ✅ **Resolved** — "Same rules re-run on the patched copy: this issue no longer appears."
- ⚠️ **Still open** — shows why; button "Explain again".
- 🆕 **New issue introduced** — lists new findings.
Shows scan metadata: analyzers + versions, code hash before/after.

### S7 Report tab
Preview + buttons Export PDF / HTML / JSON. Summary: before vs after severity chart.

### S8 History
Table of past scans (date, file, findings, resolved %), open / delete (retention controls).

## 4. Finding status timeline component
`Detected → Explained → Fix proposed → Approved → Verified`, current step highlighted, failure loops back with an arrow label "Not resolved: back to explanation".

## 5. States to implement for every async view
loading skeleton · empty · error (with retry) · success. Scan progress shows stages: Validating → Analysing → Explaining → Preparing fixes.

## 6. Microcopy examples
- Critical SQLi title: "Anyone can read your whole user table through this search box"
- Button: "Approve & apply to a copy" (not "Fix")
- Verified: "Proof: re-scan found 0 occurrences of this rule in the patched copy."

## 7. Accessibility
Keyboard focus rings, aria-labels on icon buttons, aria-live for scan status, contrast AA, reduced-motion respected.

## 8. Security UX
Show lock/"Code is analysed, never executed" badge in editor header; redaction notice "Secrets masked before AI call" when an LLM is used.
