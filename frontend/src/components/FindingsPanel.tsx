import { CheckCheck, ChevronRight, Filter, Loader2 } from 'lucide-react';
import type { Finding, ScanSummary, Severity } from '../types/api';
import { SeverityBadge, StatusPill } from './SeverityBadge';

interface FindingsPanelProps {
  summary: ScanSummary | null;
  findings: Finding[];
  loading?: boolean;
  selectedFindingId: string | null;
  severityFilter: string;
  statusFilter: string;
  onSeverityFilterChange: (v: string) => void;
  onStatusFilterChange: (v: string) => void;
  onSelectFinding: (finding: Finding) => void;
  onApproveAll: () => void;
  approvingAll: boolean;
}

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

const LEFT_ACCENT: Record<Severity, string> = {
  critical: 'border-l-red-600',
  high: 'border-l-orange-500',
  medium: 'border-l-amber-500',
  low: 'border-l-tp-subtle',
  info: 'border-l-tp-borderStrong',
};

export function FindingsPanel({
  summary,
  findings,
  loading = false,
  selectedFindingId,
  severityFilter,
  statusFilter,
  onSeverityFilterChange,
  onStatusFilterChange,
  onSelectFinding,
  onApproveAll,
  approvingAll,
}: FindingsPanelProps) {
  const hasProposed = findings.some(
    (f) => f.status === 'fix_proposed' && f.severity !== 'info'
  );

  return (
    <div className="space-y-3.5">
      {summary && (
        <div className="grid grid-cols-5 gap-1.5">
          {SEVERITIES.map((sev) => {
            const selected = severityFilter === sev;
            return (
              <button
                key={sev}
                type="button"
                onClick={() => onSeverityFilterChange(selected ? '' : sev)}
                className={`rounded-btn border px-2 py-2 text-center transition ${
                  selected
                    ? 'border-tp-ink bg-tp-primary text-tp-primaryInk shadow-sm'
                    : 'border-tp-border bg-tp-surface hover:border-tp-borderStrong hover:bg-tp-surfaceAlt/60'
                }`}
              >
                <div
                  className={`text-[10px] font-semibold uppercase tracking-wide ${
                    selected ? 'text-tp-primaryInk/80' : 'text-tp-muted'
                  }`}
                >
                  {sev}
                </div>
                <div
                  className={`mt-0.5 font-display text-base font-bold ${
                    selected ? 'text-tp-primaryInk' : 'text-tp-ink'
                  }`}
                >
                  {summary.by_severity[sev] ?? 0}
                </div>
              </button>
            );
          })}
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs">
          <Filter className="h-3.5 w-3.5 text-tp-muted" aria-hidden="true" />
          <select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => onStatusFilterChange(e.target.value)}
            className="rounded-btn border border-tp-border bg-tp-surface px-2.5 py-1.5 text-xs font-medium text-tp-ink focus:border-tp-borderStrong focus:outline-none"
          >
            <option value="">All statuses</option>
            <option value="fix_proposed">Fix proposed</option>
            <option value="explained">Explained</option>
            <option value="verified">Verified</option>
            <option value="false_positive">False positive</option>
          </select>
          {(severityFilter || statusFilter) && (
            <button
              type="button"
              onClick={() => {
                onSeverityFilterChange('');
                onStatusFilterChange('');
              }}
              className="text-xs font-medium text-tp-ink underline hover:opacity-75"
            >
              Clear
            </button>
          )}
        </div>

        {hasProposed && (
          <button
            type="button"
            onClick={onApproveAll}
            disabled={approvingAll}
            className="inline-flex items-center gap-1.5 rounded-btn bg-tp-accent px-3 py-1.5 text-xs font-semibold text-tp-accentInk hover:opacity-90 transition disabled:opacity-50"
          >
            <CheckCheck className="h-3.5 w-3.5" aria-hidden="true" />
            {approvingAll ? 'Applying all…' : 'Approve & verify all'}
          </button>
        )}
      </div>

      {loading && findings.length === 0 ? (
        <div className="flex items-center justify-center gap-2 rounded-card border border-tp-border bg-tp-surface p-8 text-center text-sm text-tp-muted">
          <Loader2 className="h-4 w-4 animate-spin text-tp-accent" aria-hidden="true" />
          Loading findings…
        </div>
      ) : findings.length === 0 ? (
        <div className="rounded-card border border-tp-border bg-tp-surface p-8 text-center text-sm text-tp-muted">
          No findings match the current filter.
        </div>
      ) : (
        <ul className="space-y-2" aria-label="Findings list">
          {findings.map((f) => {
            const active = f.id === selectedFindingId;
            return (
              <li key={f.id}>
                <button
                  type="button"
                  onClick={() => onSelectFinding(f)}
                  className={`group w-full text-left rounded-card border border-l-[3px] p-3.5 transition focus:outline-none focus:ring-2 focus:ring-tp-ink/20 ${
                    LEFT_ACCENT[f.severity]
                  } ${
                    active
                      ? 'border-tp-ink bg-tp-surface shadow-card'
                      : 'border-tp-border bg-tp-surface hover:border-tp-borderStrong hover:bg-tp-surfaceAlt/40'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <SeverityBadge severity={f.severity} />
                    <div className="flex items-center gap-1.5">
                      <StatusPill status={f.status} />
                      <ChevronRight
                        className="h-3.5 w-3.5 text-tp-subtle group-hover:text-tp-ink transition"
                        aria-hidden="true"
                      />
                    </div>
                  </div>
                  <div className="mt-2 text-sm font-semibold text-tp-ink leading-snug">
                    {f.title}
                  </div>
                  <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-tp-muted">
                    <span className="font-mono font-medium text-tp-ink">Line {f.line}</span>
                    <span className="rounded bg-tp-surfaceAlt px-1.5 py-0.5 font-mono text-[11px] border border-tp-border">
                      {f.cwe}
                    </span>
                    <span className="rounded bg-tp-surfaceAlt px-1.5 py-0.5 font-mono text-[11px] border border-tp-border">
                      {f.rule_id}
                    </span>
                    {f.needs_review && (
                      <span className="rounded bg-amber-500/10 px-1.5 py-0.5 text-[11px] font-medium text-amber-800 dark:text-amber-300 border border-amber-500/25">
                        Needs review
                      </span>
                    )}
                  </div>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
