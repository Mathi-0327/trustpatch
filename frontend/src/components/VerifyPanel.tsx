import {
  AlertOctagon,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import type { Finding } from '../types/api';

interface VerifyPanelProps {
  finding: Finding | null;
  onExplainAgain: (findingId: string) => void;
  onGoToReport: () => void;
}

export function VerifyPanel({ finding, onExplainAgain, onGoToReport }: VerifyPanelProps) {
  if (!finding) {
    return (
      <div className="rounded-card border border-tp-border bg-tp-surface p-8 text-center text-sm text-tp-muted">
        Select a finding to view its verification proof.
      </div>
    );
  }

  const ver = finding.verification;
  if (!ver) {
    return (
      <div className="rounded-card border border-tp-border bg-tp-surface p-8 text-center text-sm text-tp-muted">
        No verification run yet. Review and approve a fix in the{' '}
        <strong className="text-tp-ink">Fix</strong> tab to re-scan a patched copy.
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {ver.verdict === 'resolved' && (
        <div className="rounded-card border-2 border-tp-accent/60 bg-tp-accent/10 p-5 space-y-4">
          <div className="flex items-start gap-3">
            <CheckCircle2 className="h-7 w-7 text-tp-accent shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <div className="font-display text-lg font-bold text-tp-ink">
                Resolved &amp; Verified
              </div>
              <p className="text-sm text-tp-muted mt-0.5 leading-relaxed">
                Proof: re-scan found 0 occurrences of this rule in the patched copy.
              </p>
            </div>
          </div>
          <div className="flex justify-end">
            <button
              type="button"
              onClick={onGoToReport}
              className="inline-flex items-center gap-1.5 rounded-btn bg-tp-accent px-3.5 py-2 text-xs font-semibold text-tp-accentInk hover:opacity-90 transition"
            >
              Export Verification Report
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      )}

      {ver.verdict === 'new_issue_introduced' && (
        <div className="rounded-card border-2 border-red-500/50 bg-red-500/10 p-5 space-y-3">
          <div className="flex items-start gap-3">
            <ShieldAlert className="h-7 w-7 text-red-600 dark:text-red-400 shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <div className="font-display text-lg font-bold text-red-700 dark:text-red-200">
                New Issue Introduced
              </div>
              <p className="text-sm text-red-800/90 dark:text-red-100/90 mt-0.5 leading-relaxed">
                Verification blocked this patch from finalizing because re-scanning detected new
                vulnerabilities.
              </p>
            </div>
          </div>

          <ul className="space-y-1.5">
            {ver.new_findings.map((nf, idx) => (
              <li
                key={idx}
                className="rounded-btn border border-red-500/30 bg-tp-surface px-3 py-2 text-xs text-tp-ink"
              >
                <span className="font-bold uppercase text-red-600 dark:text-red-400">
                  {nf.severity}
                </span>{' '}
                · <span className="font-mono">{nf.rule_id}</span> (Line {nf.line}): {nf.title}
              </li>
            ))}
          </ul>
        </div>
      )}

      {ver.verdict === 'still_open' && (
        <div className="rounded-card border-2 border-orange-500/50 bg-orange-500/10 p-5 space-y-3">
          <div className="flex items-start gap-3">
            <AlertTriangle
              className="h-7 w-7 text-orange-600 dark:text-orange-400 shrink-0 mt-0.5"
              aria-hidden="true"
            />
            <div>
              <div className="font-display text-lg font-bold text-orange-800 dark:text-orange-200">
                Still Open
              </div>
              <p className="text-sm text-orange-900/90 dark:text-orange-100/90 mt-0.5 leading-relaxed">
                The same finding fingerprint still appears after re-scanning the patched copy.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onExplainAgain(finding.id)}
            className="inline-flex items-center gap-1.5 rounded-btn border border-orange-500/40 bg-tp-surface px-3 py-1.5 text-xs font-semibold text-tp-ink hover:bg-tp-surfaceAlt transition"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Explain again
          </button>
        </div>
      )}

      {ver.verdict === 'patch_rejected' && (
        <div className="rounded-card border-2 border-red-500/45 bg-red-500/10 p-5">
          <div className="flex items-start gap-3">
            <AlertOctagon
              className="h-7 w-7 text-red-600 dark:text-red-400 shrink-0 mt-0.5"
              aria-hidden="true"
            />
            <div>
              <div className="font-display text-lg font-bold text-red-700 dark:text-red-200">
                Patch Rejected
              </div>
              <p className="text-sm text-red-800/90 dark:text-red-100/90 mt-0.5 leading-relaxed">
                Patch safety checks failed (applies cleanly:{' '}
                {String(ver.patch_checks.applies_cleanly)}, parses:{' '}
                {String(ver.patch_checks.parses)}).
              </p>
            </div>
          </div>
        </div>
      )}

      <div className="rounded-card border border-tp-border bg-tp-surface p-4 space-y-2.5 text-xs shadow-card">
        <div className="text-[11px] font-semibold uppercase tracking-wider text-tp-muted">
          Verification Audit Metadata
        </div>
        <div className="grid grid-cols-1 gap-1.5 font-mono text-tp-ink bg-tp-surfaceAlt/60 rounded-btn p-3 border border-tp-border">
          <div className="truncate">Before SHA-256: {ver.code_sha256_before}</div>
          <div className="truncate">After SHA-256:  {ver.code_sha256_after}</div>
          <div>
            Patch checks: applies={String(ver.patch_checks.applies_cleanly)} · parses=
            {String(ver.patch_checks.parses)} · changed_ratio=
            {(ver.patch_checks.changed_line_ratio * 100).toFixed(1)}%
          </div>
        </div>
        <div className="text-tp-muted">
          Analyzers re-run:{' '}
          <span className="font-mono text-tp-ink">
            {ver.analyzers.map((a) => `${a.name} (${a.version})`).join(', ') || 'none'}
          </span>
        </div>
      </div>
    </div>
  );
}
