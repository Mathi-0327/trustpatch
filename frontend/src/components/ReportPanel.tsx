import { useState } from 'react';
import { Code2, Download, FileJson, FileText, Globe } from 'lucide-react';
import { Bar, BarChart, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from '../api/client';
import { useTheme } from '../context/ThemeContext';
import type { Finding, Scan } from '../types/api';
import { SeverityBadge, StatusPill } from './SeverityBadge';

interface ReportPanelProps {
  scan: Scan | null;
  findings: Finding[];
  onDownloadCorrected?: () => void;
  hasCorrectedCode?: boolean;
}

export function ReportPanel({
  scan,
  findings,
  onDownloadCorrected,
  hasCorrectedCode = false,
}: ReportPanelProps) {
  const { theme } = useTheme();
  const [exporting, setExporting] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (!scan) {
    return (
      <div className="rounded-card border border-tp-border bg-tp-surface p-8 text-center text-sm text-tp-muted">
        Run a scan first to preview and export security and code-quality reports.
      </div>
    );
  }

  const levels = ['critical', 'high', 'medium', 'low', 'info'] as const;
  const syntaxCount = findings.filter((f) => f.rule_id.startsWith('ERR-')).length;
  const securityCount = findings.length - syntaxCount;

  const chartData = levels.map((lvl) => {
    const before = findings.filter((f) => f.severity === lvl).length;
    const after = findings.filter(
      (f) => f.severity === lvl && f.status !== 'verified' && f.status !== 'false_positive'
    ).length;
    return {
      severity: lvl.toUpperCase(),
      Before: before,
      After: after,
    };
  });

  const handleExport = async (format: 'html' | 'pdf' | 'json') => {
    setError(null);
    setExporting(format);
    try {
      const created = await api.createReport(scan.id, format);
      const res = await fetch(created.download_url, { credentials: 'include' });
      if (!res.ok) {
        throw new Error(`Download failed (${res.status})`);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `trustpatch-report-${scan.id.slice(0, 8)}.${format}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Export failed');
    } finally {
      setExporting(null);
    }
  };

  const axisColor = theme === 'dark' ? '#A1A1AA' : '#5C5C58';
  const tooltipStyle =
    theme === 'dark'
      ? {
          backgroundColor: '#141416',
          borderColor: '#2A2A2E',
          color: '#F4F4F5',
          fontSize: '12px',
          borderRadius: '8px',
        }
      : {
          backgroundColor: '#FFFFFF',
          borderColor: '#E2E2DD',
          color: '#141413',
          fontSize: '12px',
          borderRadius: '8px',
        };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
        <div className="rounded-card border border-tp-border bg-tp-surface p-3.5 shadow-card">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-tp-muted">
            Syntax Errors
          </div>
          <div className="mt-1 font-display text-xl font-bold text-red-600 dark:text-red-400">
            {syntaxCount}
          </div>
        </div>
        <div className="rounded-card border border-tp-border bg-tp-surface p-3.5 shadow-card">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-tp-muted">
            Security Risks
          </div>
          <div className="mt-1 font-display text-xl font-bold text-orange-600 dark:text-orange-400">
            {securityCount}
          </div>
        </div>
        <div className="rounded-card border border-tp-border bg-tp-surface p-3.5 shadow-card">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-tp-muted">
            Resolved
          </div>
          <div className="mt-1 font-display text-xl font-bold text-tp-accent">
            {scan.summary.resolved}
          </div>
        </div>
        <div className="rounded-card border border-tp-border bg-tp-surface p-3.5 shadow-card">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-tp-muted">
            Open
          </div>
          <div className="mt-1 font-display text-xl font-bold text-amber-600 dark:text-amber-300">
            {scan.summary.open}
          </div>
        </div>
      </div>

      <div className="rounded-card border border-tp-border bg-tp-surface p-4 shadow-card">
        <div className="mb-3 text-[11px] font-semibold uppercase tracking-wider text-tp-muted">
          Before vs After Severity
        </div>
        <div className="h-48 w-full min-w-0">
          <ResponsiveContainer width="100%" height={188} minWidth={0}>
            <BarChart data={chartData}>
              <XAxis dataKey="severity" stroke={axisColor} fontSize={11} />
              <YAxis stroke={axisColor} fontSize={11} allowDecimals={false} />
              <Tooltip contentStyle={tooltipStyle} />
              <Legend wrapperStyle={{ fontSize: '12px' }} />
              <Bar dataKey="Before" fill="#DC2626" radius={[4, 4, 0, 0]} isAnimationActive={false} />
              <Bar dataKey="After" fill="#059669" radius={[4, 4, 0, 0]} isAnimationActive={false} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={() => handleExport('pdf')}
          disabled={exporting !== null}
          className="inline-flex items-center gap-1.5 rounded-btn bg-tp-primary px-3.5 py-2 text-xs font-semibold text-tp-primaryInk hover:opacity-90 transition disabled:opacity-50"
        >
          <FileText className="h-3.5 w-3.5" aria-hidden="true" />
          {exporting === 'pdf' ? 'Exporting PDF…' : 'Export PDF'}
        </button>
        <button
          type="button"
          onClick={() => handleExport('html')}
          disabled={exporting !== null}
          className="inline-flex items-center gap-1.5 rounded-btn border border-tp-border bg-tp-surface px-3.5 py-2 text-xs font-medium text-tp-ink hover:bg-tp-surfaceAlt transition disabled:opacity-50"
        >
          <Globe className="h-3.5 w-3.5 text-tp-muted" aria-hidden="true" />
          {exporting === 'html' ? 'Exporting HTML…' : 'Export HTML'}
        </button>
        <button
          type="button"
          onClick={() => handleExport('json')}
          disabled={exporting !== null}
          className="inline-flex items-center gap-1.5 rounded-btn border border-tp-border bg-tp-surface px-3.5 py-2 text-xs font-medium text-tp-ink hover:bg-tp-surfaceAlt transition disabled:opacity-50"
        >
          <FileJson className="h-3.5 w-3.5 text-tp-muted" aria-hidden="true" />
          {exporting === 'json' ? 'Exporting JSON…' : 'Export JSON'}
        </button>

        {hasCorrectedCode && onDownloadCorrected && (
          <button
            type="button"
            onClick={onDownloadCorrected}
            className="inline-flex items-center gap-1.5 rounded-btn border border-tp-accent/40 bg-tp-accent/10 px-3.5 py-2 text-xs font-semibold text-tp-accent hover:bg-tp-accent/15 transition"
          >
            <Code2 className="h-3.5 w-3.5" aria-hidden="true" />
            Download Corrected ({scan.filename})
          </button>
        )}
      </div>

      {error && (
        <div className="rounded-btn border border-red-500/35 bg-red-500/10 p-2.5 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      <div className="rounded-card border border-tp-border bg-tp-surface overflow-hidden shadow-card">
        <div className="border-b border-tp-border bg-tp-surfaceAlt/50 px-4 py-2.5 text-[11px] font-semibold uppercase tracking-wider text-tp-muted">
          Report Findings Preview ({findings.length})
        </div>
        <div className="max-h-56 overflow-y-auto divide-y divide-tp-border">
          {findings.map((f) => (
            <div key={f.id} className="flex items-center justify-between gap-3 px-4 py-2.5 text-xs">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={f.severity} />
                  <span className="font-mono text-tp-muted">L{f.line}</span>
                  <span className="font-mono text-[11px] text-tp-subtle">{f.rule_id}</span>
                </div>
                <div className="mt-1 truncate font-medium text-tp-ink">{f.title}</div>
              </div>
              <StatusPill status={f.status} />
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-card border border-tp-border bg-tp-surfaceAlt/50 p-3.5 text-xs text-tp-muted space-y-1">
        <div className="flex items-center gap-1.5 font-semibold text-tp-ink">
          <Download className="h-3.5 w-3.5" aria-hidden="true" />
          Scope &amp; Limitations
        </div>
        <p className="leading-relaxed">
          Static analysis checks code patterns and syntax without executing code. It cannot replace a
          penetration test and may report false positives. AI text is advisory; detection and
          verification are deterministic and rule-based.
        </p>
      </div>
    </div>
  );
}
