import { useState } from 'react';
import {
  ArrowRight,
  Building2,
  ChevronDown,
  ChevronUp,
  Coins,
  Flag,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  UserCheck,
  Users,
} from 'lucide-react';
import type { Finding } from '../types/api';
import { SeverityBadge } from './SeverityBadge';

interface ExplainPanelProps {
  finding: Finding | null;
  onRegenerateExplain: (findingId: string) => void;
  onMarkFalsePositive: (findingId: string) => void;
  onGoToFix: () => void;
  busy: boolean;
}

const IMPACT_ICONS: Record<string, typeof Users> = {
  users: Users,
  accounts: UserCheck,
  money: Coins,
  infrastructure: Building2,
  reputation: ShieldAlert,
};

export function ExplainPanel({
  finding,
  onRegenerateExplain,
  onMarkFalsePositive,
  onGoToFix,
  busy,
}: ExplainPanelProps) {
  const [techOpen, setTechOpen] = useState(false);

  if (!finding) {
    return (
      <div className="rounded-card border border-tp-border bg-tp-surface p-8 text-center text-sm text-tp-muted">
        Select a finding to inspect its plain-language explanation and human impact.
      </div>
    );
  }

  const exp = finding.explanation;
  const imp = finding.impact;

  return (
    <div className="space-y-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <SeverityBadge severity={finding.severity} />
          <span className="rounded bg-tp-surfaceAlt px-2 py-0.5 font-mono text-xs font-medium text-tp-ink border border-tp-border">
            Line {finding.line}
          </span>
        </div>
        {exp && (
          <span className="inline-flex items-center gap-1 rounded-full border border-tp-border bg-tp-surface px-2.5 py-0.5 text-[11px] font-medium text-tp-muted">
            <Sparkles className="h-3 w-3 text-tp-accent" aria-hidden="true" />
            {exp.source === 'ai' ? 'AI-explained' : 'Template'}
          </span>
        )}
      </div>

      <h3 className="font-display text-base font-bold text-tp-ink leading-snug">
        {finding.title}
      </h3>

      {exp && (
        <>
          <div className="rounded-card border border-tp-border bg-tp-surface p-4 shadow-card space-y-2.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-tp-muted">
              What is wrong
            </div>
            <p className="text-sm text-tp-ink leading-relaxed">{exp.what}</p>
            <pre className="rounded-btn border border-tp-border bg-tp-surfaceAlt p-2.5 font-mono text-xs text-tp-ink overflow-x-auto">
              {finding.snippet}
            </pre>
          </div>

          <div className="rounded-card border border-tp-border bg-tp-surface p-4 shadow-card space-y-1.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-tp-muted">
              Why it matters
            </div>
            <p className="text-sm text-tp-ink leading-relaxed">{exp.why_it_matters}</p>
          </div>
        </>
      )}

      {imp && (
        <div className="rounded-card border border-amber-500/35 bg-amber-500/5 p-4 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-amber-800 dark:text-amber-300">
              Who could be harmed
            </span>
            <span className="rounded-full border border-amber-500/30 bg-amber-500/15 px-2.5 py-0.5 text-[11px] font-semibold uppercase text-amber-800 dark:text-amber-200">
              Impact: {imp.level}
            </span>
          </div>
          <p className="text-sm font-medium text-tp-ink leading-relaxed">{imp.story}</p>
          <div className="flex flex-wrap gap-1.5 pt-0.5">
            {imp.who_is_affected.map((who) => {
              const Icon = IMPACT_ICONS[who] ?? Users;
              return (
                <span
                  key={who}
                  className="inline-flex items-center gap-1.5 rounded-full border border-tp-border bg-tp-surface px-2.5 py-0.5 text-xs font-medium text-tp-ink capitalize"
                >
                  <Icon className="h-3 w-3 text-amber-600 dark:text-amber-300" aria-hidden="true" />
                  {who}
                </span>
              );
            })}
          </div>
        </div>
      )}

      {exp && (
        <div className="rounded-card border border-tp-border bg-tp-surface p-4 shadow-card space-y-1.5">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-tp-muted">
            How an attacker might abuse it
          </div>
          <p className="text-sm text-tp-ink leading-relaxed">{exp.how_exploited}</p>
        </div>
      )}

      <div className="rounded-card border border-tp-border bg-tp-surface">
        <button
          type="button"
          onClick={() => setTechOpen((v) => !v)}
          className="flex w-full items-center justify-between px-4 py-2.5 text-xs font-semibold text-tp-muted hover:text-tp-ink transition"
        >
          <span>
            Technical details ({finding.rule_id} · {finding.cwe})
          </span>
          {techOpen ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
        </button>
        {techOpen && (
          <dl className="border-t border-tp-border px-4 py-3 text-xs space-y-1.5">
            <div className="flex justify-between">
              <dt className="text-tp-muted">Rule ID</dt>
              <dd className="font-mono text-tp-ink">{finding.rule_id}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-tp-muted">CWE</dt>
              <dd className="font-mono text-tp-ink">{finding.cwe}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-tp-muted">OWASP</dt>
              <dd className="text-tp-ink">{finding.owasp}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-tp-muted">Detected by</dt>
              <dd className="font-mono text-tp-ink">{finding.source_tool}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-tp-muted">Confidence</dt>
              <dd className="capitalize text-tp-ink">{finding.confidence}</dd>
            </div>
          </dl>
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => onRegenerateExplain(finding.id)}
            disabled={busy}
            className="inline-flex items-center gap-1.5 rounded-btn border border-tp-border bg-tp-surface px-3 py-1.5 text-xs font-medium text-tp-ink hover:bg-tp-surfaceAlt transition disabled:opacity-50"
          >
            <RefreshCw className="h-3.5 w-3.5 text-tp-muted" aria-hidden="true" />
            Explain again
          </button>
          {finding.status !== 'false_positive' && (
            <button
              type="button"
              onClick={() => onMarkFalsePositive(finding.id)}
              disabled={busy}
              className="inline-flex items-center gap-1.5 rounded-btn border border-tp-border bg-tp-surface px-3 py-1.5 text-xs font-medium text-tp-muted hover:text-tp-ink hover:bg-tp-surfaceAlt transition disabled:opacity-50"
            >
              <Flag className="h-3.5 w-3.5" aria-hidden="true" />
              Mark false positive
            </button>
          )}
        </div>

        <button
          type="button"
          onClick={onGoToFix}
          className="inline-flex items-center gap-1.5 rounded-btn bg-tp-primary px-3.5 py-1.5 text-xs font-semibold text-tp-primaryInk hover:opacity-90 transition"
        >
          Review Fix
          <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}
