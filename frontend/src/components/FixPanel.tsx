import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCheck,
  Columns2,
  FileDiff,
  FlaskConical,
  RefreshCw,
  X,
} from 'lucide-react';
import type { Finding } from '../types/api';
import { buildPreviewPatchedCode, computeFullFileSideBySide } from '../utils/diffUtils';
import { DiffViewer } from './DiffViewer';
import { SeverityBadge, StatusPill } from './SeverityBadge';

interface FixPanelProps {
  finding: Finding | null;
  findings?: Finding[];
  sourceCode: string;
  originalCode?: string;
  patchedCode?: string | null;
  onApprove: (findingId: string, customDiff?: string) => void;
  onApproveAll?: () => void;
  onReject: (findingId: string) => void;
  onRegenerate: (findingId: string) => void;
  onSelectFinding?: (finding: Finding) => void;
  busy: boolean;
}

type FixViewMode = 'all' | 'full_file' | 'single';

function buildEvalToExecDemoDiff(
  sourceCode: string,
  filename: string,
  targetLine: number
): string | null {
  const lines = sourceCode.split('\n');
  let idx = targetLine - 1;
  if (idx < 0 || idx >= lines.length || !lines[idx].includes('eval(')) {
    idx = lines.findIndex((l) => /\beval\(/.test(l) && !l.includes('literal_eval('));
  }
  if (idx < 0 || idx >= lines.length) return null;
  const line = lines[idx];
  const actualLineNum = idx + 1;
  const indent = line.slice(0, line.length - line.trimStart().length);
  return [
    `--- a/${filename}`,
    `+++ b/${filename}`,
    `@@ -${actualLineNum},1 +${actualLineNum},2 @@`,
    `-${line}`,
    `+${indent}exec(expr)`,
    `+${indent}return "ok"`,
    '',
  ].join('\n');
}

export function FixPanel({
  finding,
  findings = [],
  sourceCode,
  originalCode,
  patchedCode = null,
  onApprove,
  onApproveAll,
  onReject,
  onRegenerate,
  onSelectFinding,
  busy,
}: FixPanelProps) {
  const patchableFindings = useMemo(
    () =>
      [...findings]
        .filter((f) => Boolean(f.fix?.diff))
        .sort((a, b) => a.line - b.line),
    [findings]
  );

  const [viewMode, setViewMode] = useState<FixViewMode>(() =>
    patchableFindings.length > 1 ? 'all' : 'single'
  );

  const effectiveMode: FixViewMode =
    patchableFindings.length === 0 ? 'single' : viewMode;

  const baseOriginal = originalCode ?? sourceCode;
  const fullFileRows = useMemo(() => {
    if (effectiveMode !== 'full_file' || !baseOriginal) return [];
    const previewAfter = buildPreviewPatchedCode(baseOriginal, findings, patchedCode);
    return computeFullFileSideBySide(baseOriginal, previewAfter);
  }, [effectiveMode, baseOriginal, findings, patchedCode]);

  const hasPendingProposed = useMemo(
    () => findings.some((f) => f.status === 'fix_proposed' && f.severity !== 'info'),
    [findings]
  );

  if (!finding && patchableFindings.length === 0) {
    return (
      <div className="rounded-card border border-tp-border bg-tp-surface p-8 text-center text-sm text-tp-muted">
        Select a finding to review its suggested patch.
      </div>
    );
  }

  const fix = finding?.fix ?? null;
  const badPatchDiff =
    finding && (finding.rule_id === 'B307' || finding.rule_id === 'AST-006')
      ? buildEvalToExecDemoDiff(sourceCode, finding.file, finding.line)
      : null;

  return (
    <div className="space-y-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-btn border border-amber-500/35 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-900 dark:text-amber-200">
        <span className="inline-flex items-center gap-2 font-medium">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          Review before applying. Changes apply to an isolated copy and are re-scanned for proof.
        </span>
      </div>

      {/* Mode Switcher + Batch Approve Bar */}
      {patchableFindings.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-card border border-tp-border bg-tp-surface p-2 shadow-card">
          <div className="inline-flex flex-wrap rounded-btn border border-tp-border bg-tp-surfaceAlt/60 p-0.5 gap-0.5">
            <button
              type="button"
              onClick={() => setViewMode('all')}
              className={`inline-flex items-center gap-1.5 rounded-[5px] px-2.5 py-1 text-xs font-medium transition ${
                effectiveMode === 'all'
                  ? 'bg-tp-primary text-tp-primaryInk'
                  : 'text-tp-muted hover:text-tp-ink'
              }`}
            >
              <FileDiff className="h-3.5 w-3.5" aria-hidden="true" />
              All Errors &amp; Fixes ({patchableFindings.length})
            </button>
            <button
              type="button"
              onClick={() => setViewMode('full_file')}
              className={`inline-flex items-center gap-1.5 rounded-[5px] px-2.5 py-1 text-xs font-medium transition ${
                effectiveMode === 'full_file'
                  ? 'bg-tp-primary text-tp-primaryInk'
                  : 'text-tp-muted hover:text-tp-ink'
              }`}
            >
              <Columns2 className="h-3.5 w-3.5" aria-hidden="true" />
              Full File Diff
            </button>
            {finding && (
              <button
                type="button"
                onClick={() => setViewMode('single')}
                className={`rounded-[5px] px-2.5 py-1 text-xs font-medium transition ${
                  effectiveMode === 'single'
                    ? 'bg-tp-primary text-tp-primaryInk'
                    : 'text-tp-muted hover:text-tp-ink'
                }`}
              >
                Selected (L{finding.line})
              </button>
            )}
          </div>

          {hasPendingProposed && onApproveAll && (
            <button
              type="button"
              onClick={onApproveAll}
              disabled={busy}
              className="inline-flex items-center gap-1.5 rounded-btn bg-tp-accent px-3 py-1.5 text-xs font-semibold text-tp-accentInk hover:opacity-90 transition disabled:opacity-50"
            >
              <CheckCheck className="h-3.5 w-3.5" aria-hidden="true" />
              {busy ? 'Verifying all…' : 'Approve & verify all'}
            </button>
          )}
        </div>
      )}

      {/* VIEW 1: ALL ERRORS BEFORE (LEFT) vs ALL FIXES AFTER (RIGHT) */}
      {effectiveMode === 'all' && (
        <div className="space-y-3">
          <div className="hidden sm:grid sm:grid-cols-2 rounded-t-card border border-tp-border bg-tp-surfaceAlt text-[11px] font-semibold text-tp-muted">
            <div className="px-3 py-2 border-r border-tp-border">
              Before (All Original Errors)
            </div>
            <div className="px-3 py-2">After (All Proposed / Applied Fixes)</div>
          </div>

          {patchableFindings.map((item, idx) => (
            <div
              key={item.id}
              className="rounded-card border border-tp-border bg-tp-surface overflow-hidden shadow-card"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-tp-border bg-tp-surfaceAlt/50 px-3 py-2">
                <button
                  type="button"
                  onClick={() => {
                    onSelectFinding?.(item);
                    setViewMode('single');
                  }}
                  className="flex flex-wrap items-center gap-2 text-left hover:opacity-80 transition"
                >
                  <span className="font-mono text-[11px] font-semibold text-tp-subtle">
                    #{idx + 1}
                  </span>
                  <SeverityBadge severity={item.severity} />
                  <span className="font-mono text-xs font-semibold text-tp-ink">
                    Line {item.line}
                  </span>
                  <span className="text-xs font-semibold text-tp-ink">{item.title}</span>
                </button>

                <div className="flex items-center gap-2">
                  <StatusPill status={item.status} />
                  {item.status !== 'verified' && item.status !== 'false_positive' && (
                    <button
                      type="button"
                      onClick={() => onApprove(item.id)}
                      disabled={busy}
                      className="inline-flex items-center gap-1 rounded-btn bg-tp-accent px-2.5 py-1 text-[11px] font-semibold text-tp-accentInk hover:opacity-90 transition disabled:opacity-50"
                    >
                      <Check className="h-3 w-3" aria-hidden="true" />
                      Approve
                    </button>
                  )}
                </div>
              </div>

              <DiffViewer diff={item.fix!.diff} hideHeader />

              {item.fix!.reasoning.length > 0 && (
                <div className="border-t border-tp-border bg-tp-surfaceAlt/30 px-3 py-2 text-[11px] text-tp-muted">
                  <span className="font-semibold text-tp-ink">Why safe:</span>{' '}
                  {item.fix!.reasoning.join(' · ')}
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {/* VIEW 2: FULL FILE SIDE-BY-SIDE BEFORE vs AFTER */}
      {effectiveMode === 'full_file' && (
        <div className="space-y-2">
          <div className="text-xs text-tp-muted">
            Showing complete file comparison: original code on the left vs all proposed/verified
            remediations applied on the right.
          </div>
          <DiffViewer rows={fullFileRows} />
        </div>
      )}

      {/* VIEW 3: SINGLE SELECTED FINDING */}
      {effectiveMode === 'single' && finding && (
        <>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <SeverityBadge severity={finding.severity} />
              <span className="font-mono text-xs font-semibold text-tp-ink">
                Line {finding.line}
              </span>
              <span className="text-xs font-semibold text-tp-ink">{finding.title}</span>
            </div>
            {fix && (
              <span className="rounded-full border border-tp-border bg-tp-surface px-2.5 py-0.5 text-[11px] font-medium text-tp-ink">
                {fix.source === 'ai' ? 'AI-suggested' : 'Template fix'}
              </span>
            )}
          </div>

          {!fix ? (
            <div className="rounded-card border border-tp-border bg-tp-surface p-5 text-sm text-tp-muted space-y-3 shadow-card">
              <p className="font-display font-bold text-tp-ink">Manual fix guidance</p>
              <p className="leading-relaxed">
                {finding.explanation?.how_to_fix ??
                  'Review the flagged line and apply secure coding practices.'}
              </p>
              <button
                type="button"
                onClick={() => onRegenerate(finding.id)}
                disabled={busy}
                className="inline-flex items-center gap-1.5 rounded-btn border border-tp-border bg-tp-surfaceAlt px-3 py-1.5 text-xs font-medium text-tp-ink hover:bg-tp-surfaceHover transition disabled:opacity-50"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                Try generating fix
              </button>
            </div>
          ) : (
            <>
              <DiffViewer diff={fix.diff} />

              <div className="rounded-card border border-tp-border bg-tp-surface p-4 shadow-card">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-tp-muted">
                  Why this patch makes it safe
                </div>
                <ul className="mt-2 list-disc pl-5 space-y-1.5 text-sm text-tp-ink leading-relaxed">
                  {fix.reasoning.map((bullet, idx) => (
                    <li key={idx}>{bullet}</li>
                  ))}
                </ul>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {finding.status !== 'verified' && finding.status !== 'false_positive' && (
                  <button
                    type="button"
                    onClick={() => onApprove(finding.id)}
                    disabled={busy}
                    className="inline-flex items-center gap-1.5 rounded-btn bg-tp-accent px-4 py-2 text-xs font-semibold text-tp-accentInk hover:opacity-90 transition disabled:opacity-50"
                  >
                    <Check className="h-3.5 w-3.5" aria-hidden="true" />
                    {busy ? 'Verifying…' : 'Approve & apply to a copy'}
                  </button>
                )}

                {finding.status === 'fix_proposed' && (
                  <button
                    type="button"
                    onClick={() => onReject(finding.id)}
                    disabled={busy}
                    className="inline-flex items-center gap-1.5 rounded-btn border border-tp-border bg-tp-surface px-3.5 py-2 text-xs font-medium text-tp-muted hover:text-tp-ink hover:bg-tp-surfaceAlt transition disabled:opacity-50"
                  >
                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                    Reject
                  </button>
                )}

                {finding.status !== 'verified' && (
                  <button
                    type="button"
                    onClick={() => onRegenerate(finding.id)}
                    disabled={busy}
                    className="inline-flex items-center gap-1.5 rounded-btn border border-tp-border bg-tp-surface px-3.5 py-2 text-xs font-medium text-tp-ink hover:bg-tp-surfaceAlt transition disabled:opacity-50"
                  >
                    <RefreshCw className="h-3.5 w-3.5 text-tp-muted" aria-hidden="true" />
                    Regenerate
                  </button>
                )}
              </div>
            </>
          )}

          {badPatchDiff && finding.status !== 'verified' && (
            <div className="rounded-card border border-tp-borderStrong bg-tp-surfaceAlt/60 p-4 text-xs space-y-2">
              <div className="font-semibold text-tp-ink flex items-center gap-1.5">
                <FlaskConical
                  className="h-3.5 w-3.5 text-orange-600 dark:text-orange-400"
                  aria-hidden="true"
                />
                Verification Honesty Demo (eval → exec)
              </div>
              <p className="text-tp-muted leading-relaxed">
                Test applying a deliberately unsafe patch that replaces{' '}
                <code className="font-mono text-tp-ink">eval()</code> with{' '}
                <code className="font-mono text-tp-ink">exec()</code> to confirm TrustPatch blocks
                new vulnerabilities.
              </p>
              <button
                type="button"
                onClick={() => onApprove(finding.id, badPatchDiff)}
                disabled={busy}
                className="rounded-btn border border-tp-borderStrong bg-tp-surface px-3 py-1.5 text-xs font-semibold text-tp-ink hover:bg-tp-surfaceHover transition disabled:opacity-50"
              >
                Demo: Apply bad patch (eval → exec)
              </button>
            </div>
          )}
        </>
      )}
    </div>
  );
}
