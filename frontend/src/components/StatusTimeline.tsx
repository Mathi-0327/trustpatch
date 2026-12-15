import { CheckCircle2, CircleDot, RotateCcw } from 'lucide-react';
import type { FindingStatus, Verdict } from '../types/api';

const STEPS: { key: FindingStatus; label: string }[] = [
  { key: 'detected', label: 'Detected' },
  { key: 'explained', label: 'Explained' },
  { key: 'fix_proposed', label: 'Fix proposed' },
  { key: 'approved', label: 'Approved' },
  { key: 'verified', label: 'Verified' },
];

const ORDER: Record<FindingStatus, number> = {
  detected: 0,
  explained: 1,
  fix_proposed: 2,
  approved: 3,
  verified: 4,
  still_open: 1,
  false_positive: 4,
};

export function StatusTimeline({
  status,
  verdict,
}: {
  status: FindingStatus;
  verdict?: Verdict;
}) {
  if (status === 'false_positive') {
    return (
      <div className="rounded-btn border border-tp-border bg-tp-surface px-3 py-2 text-xs text-tp-muted">
        Marked as <strong className="text-tp-ink">False positive</strong> by reviewer.
      </div>
    );
  }

  const activeIdx = ORDER[status] ?? 0;
  const loopedBack =
    verdict && verdict !== 'resolved' && (status === 'explained' || status === 'still_open');

  return (
    <div
      className="rounded-card border border-tp-border bg-tp-surface px-3 py-2.5 shadow-card"
      aria-label="Finding status timeline"
    >
      <div className="flex flex-wrap items-center gap-x-1 gap-y-1.5">
        {STEPS.map((step, idx) => {
          const done = idx < activeIdx || (status === 'verified' && idx === 4);
          const current = idx === activeIdx && status !== 'verified';
          return (
            <div key={step.key} className="flex items-center gap-1">
              <span
                className={`inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap ${
                  done
                    ? 'text-tp-accent bg-tp-accent/10'
                    : current
                      ? 'text-tp-ink bg-tp-surfaceAlt ring-1 ring-tp-borderStrong font-semibold'
                      : 'text-tp-subtle'
                }`}
              >
                {done ? (
                  <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />
                ) : (
                  <CircleDot className="h-3 w-3 shrink-0" aria-hidden="true" />
                )}
                {step.label}
              </span>
              {idx < STEPS.length - 1 && (
                <span className="text-tp-borderStrong text-[10px]" aria-hidden="true">
                  →
                </span>
              )}
            </div>
          );
        })}
      </div>
      {loopedBack && (
        <div className="mt-2 flex items-center gap-1.5 border-t border-tp-border pt-1.5 text-[11px] font-medium text-orange-700 dark:text-orange-300">
          <RotateCcw className="h-3 w-3 shrink-0" aria-hidden="true" />
          <span>Not resolved: back to explanation ({verdict.replace(/_/g, ' ')})</span>
        </div>
      )}
    </div>
  );
}
