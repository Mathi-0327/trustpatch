import { AlertOctagon, AlertTriangle, Info, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { FindingStatus, Severity } from '../types/api';

const SEV_CONFIG: Record<
  Severity,
  { label: string; classes: string; dot: string; Icon: typeof AlertOctagon }
> = {
  critical: {
    label: 'Critical',
    classes: 'bg-red-500/10 text-red-700 dark:text-red-300 border-red-500/30',
    dot: 'bg-red-600',
    Icon: AlertOctagon,
  },
  high: {
    label: 'High',
    classes: 'bg-orange-500/10 text-orange-700 dark:text-orange-300 border-orange-500/30',
    dot: 'bg-orange-600',
    Icon: ShieldAlert,
  },
  medium: {
    label: 'Medium',
    classes: 'bg-amber-500/10 text-amber-800 dark:text-amber-300 border-amber-500/30',
    dot: 'bg-amber-600',
    Icon: AlertTriangle,
  },
  low: {
    label: 'Low',
    classes: 'bg-tp-surfaceAlt text-tp-ink border-tp-borderStrong',
    dot: 'bg-tp-muted',
    Icon: Info,
  },
  info: {
    label: 'Info',
    classes: 'bg-tp-surfaceAlt/60 text-tp-muted border-tp-border',
    dot: 'bg-tp-subtle',
    Icon: Info,
  },
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const cfg = SEV_CONFIG[severity];
  const Icon = cfg.Icon;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-semibold ${cfg.classes}`}
    >
      <Icon className="h-3 w-3" aria-hidden="true" />
      <span>{cfg.label}</span>
    </span>
  );
}

const STATUS_STYLE: Record<FindingStatus, { label: string; classes: string }> = {
  detected: {
    label: 'Detected',
    classes: 'bg-tp-surfaceAlt text-tp-muted border-tp-border',
  },
  explained: {
    label: 'Explained',
    classes: 'bg-tp-surfaceAlt text-tp-ink border-tp-borderStrong',
  },
  fix_proposed: {
    label: 'Fix proposed',
    classes: 'bg-amber-500/10 text-amber-800 dark:text-amber-300 border-amber-500/30',
  },
  approved: {
    label: 'Approved',
    classes: 'bg-tp-accent/10 text-tp-accent border-tp-accent/30',
  },
  verified: {
    label: 'Verified',
    classes: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/35',
  },
  still_open: {
    label: 'Still open',
    classes: 'bg-orange-500/10 text-orange-700 dark:text-orange-300 border-orange-500/30',
  },
  false_positive: {
    label: 'False positive',
    classes: 'bg-tp-surfaceAlt/60 text-tp-subtle border-tp-border',
  },
};

export function StatusPill({ status }: { status: FindingStatus }) {
  const cfg = STATUS_STYLE[status];
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${cfg.classes}`}
    >
      {status === 'verified' && <ShieldCheck className="h-3 w-3" aria-hidden="true" />}
      <span>{cfg.label}</span>
    </span>
  );
}
