import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ExternalLink, Search, Shield, Trash2 } from 'lucide-react';
import { Link } from 'react-router-dom';
import { api } from '../api/client';

export function HistoryPage() {
  const queryClient = useQueryClient();
  const [searchTerm, setSearchTerm] = useState('');

  const scansQuery = useQuery({
    queryKey: ['scans-list'],
    queryFn: () => api.listScans(50, 0),
  });

  const auditQuery = useQuery({
    queryKey: ['audit-events'],
    queryFn: () => api.listAudit(30),
  });

  const deleteMut = useMutation({
    mutationFn: (scanId: string) => api.deleteScan(scanId),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['scans-list'] });
      void queryClient.invalidateQueries({ queryKey: ['audit-events'] });
    },
  });

  const scans = useMemo(() => scansQuery.data ?? [], [scansQuery.data]);
  const filteredScans = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    if (!q) return scans;
    return scans.filter(
      (s) => s.filename.toLowerCase().includes(q) || s.language.toLowerCase().includes(q)
    );
  }, [scans, searchTerm]);

  const totals = useMemo(() => {
    let findings = 0;
    let resolved = 0;
    for (const s of scans) {
      findings += s.summary.total;
      resolved += s.summary.resolved;
    }
    const rate = findings > 0 ? Math.round((resolved / findings) * 100) : null;
    return { totalScans: scans.length, findings, resolved, rate };
  }, [scans]);

  const formatResolution = (s: (typeof scans)[number]): string => {
    if (s.status === 'queued' || s.status === 'running') {
      return 'In progress';
    }
    if (s.status === 'failed') {
      return 'Failed';
    }
    if (s.summary.total === 0) {
      return '0/0 (Clean)';
    }
    const pct = Math.round((s.summary.resolved / s.summary.total) * 100);
    return `${s.summary.resolved}/${s.summary.total} (${pct}%)`;
  };

  return (
    <div className="tp-enter-up mx-auto w-full max-w-6xl px-4 sm:px-6 py-6 sm:py-8 space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-tp-ink">
            Scan History &amp; Audit
          </h1>
          <p className="mt-1 text-xs text-tp-muted">
            Review past static analysis runs, remediation progress, and cryptographic audit trails.
          </p>
        </div>

        <div className="relative w-full sm:w-64">
          <Search
            className="absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-tp-subtle"
            aria-hidden="true"
          />
          <input
            type="search"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Filter by file or language…"
            aria-label="Filter scan history"
            className="w-full rounded-btn border border-tp-border bg-tp-surface pl-8 pr-3 py-1.5 text-xs text-tp-ink placeholder-tp-subtle focus:border-tp-borderStrong focus:outline-none"
          />
        </div>
      </div>

      {/* Executive KPI Summary */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 sm:gap-4">
        <div className="rounded-card border border-tp-border bg-tp-surface p-4 shadow-card">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-tp-muted">
            Recorded Scans
          </div>
          <div className="mt-1 font-display text-2xl font-bold text-tp-ink">
            {scansQuery.isLoading ? '—' : totals.totalScans}
          </div>
        </div>
        <div className="rounded-card border border-tp-border bg-tp-surface p-4 shadow-card">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-tp-muted">
            Findings Tracked
          </div>
          <div className="mt-1 font-display text-2xl font-bold text-tp-ink">
            {scansQuery.isLoading ? '—' : totals.findings}
          </div>
        </div>
        <div className="rounded-card border border-tp-border bg-tp-surface p-4 shadow-card">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-tp-muted">
            Verified Resolution Rate
          </div>
          <div className="mt-1 font-display text-2xl font-bold text-tp-accent">
            {scansQuery.isLoading || totals.rate === null ? '—' : `${totals.rate}%`}
          </div>
        </div>
      </div>

      <section className="space-y-3">
        <h2 className="font-display text-base font-bold text-tp-ink">Recent Scans</h2>
        {scansQuery.isLoading ? (
          <div className="rounded-card border border-tp-border bg-tp-surface p-8 text-sm text-tp-muted">
            Loading scan history…
          </div>
        ) : filteredScans.length === 0 ? (
          <div className="rounded-card border border-tp-border bg-tp-surface p-8 text-center text-sm text-tp-muted">
            {scans.length === 0
              ? 'No scans yet. Open the Studio to scan your first file.'
              : 'No scans match your search filter.'}
          </div>
        ) : (
          <>
            {/* Mobile Card List (no horizontal table scrolling needed) */}
            <div className="space-y-2.5 sm:hidden">
              {filteredScans.map((s) => {
                return (
                  <div
                    key={s.id}
                    className="rounded-card border border-tp-border bg-tp-surface p-3.5 shadow-card space-y-2.5"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="truncate font-mono text-xs font-semibold text-tp-ink">
                          {s.filename}
                        </div>
                        <div className="mt-0.5 text-[11px] text-tp-muted">
                          {new Date(s.created_at).toLocaleString()}
                        </div>
                      </div>
                      <span className="shrink-0 rounded bg-tp-surfaceAlt px-1.5 py-0.5 font-mono text-[10px] text-tp-muted border border-tp-border">
                        {s.language}
                      </span>
                    </div>

                    <div className="flex items-center justify-between text-xs">
                      <span className="text-tp-muted">
                        Findings: <strong className="text-tp-ink">{s.summary.total}</strong>
                      </span>
                      <span
                        className={`font-medium ${
                          s.status === 'failed'
                            ? 'text-red-600 dark:text-red-400'
                            : s.status === 'running' || s.status === 'queued'
                              ? 'text-tp-muted'
                              : 'text-tp-accent'
                        }`}
                      >
                        Resolved: {formatResolution(s)}
                      </span>
                    </div>

                    <div className="flex items-center gap-2 pt-1 border-t border-tp-border">
                      <Link
                        to={`/scans/${s.id}`}
                        className="flex-1 inline-flex items-center justify-center gap-1 rounded-btn border border-tp-border bg-tp-surfaceAlt/60 px-2.5 py-1.5 text-xs font-medium text-tp-ink hover:bg-tp-surfaceAlt transition"
                      >
                        <ExternalLink className="h-3 w-3 text-tp-muted" aria-hidden="true" />
                        Open
                      </Link>
                      <button
                        type="button"
                        onClick={() => deleteMut.mutate(s.id)}
                        aria-label={`Delete scan ${s.filename}`}
                        className="inline-flex items-center justify-center gap-1 rounded-btn border border-red-500/30 bg-red-500/10 px-3 py-1.5 text-xs font-medium text-red-700 dark:text-red-300 hover:bg-red-500/20 transition"
                      >
                        <Trash2 className="h-3 w-3" aria-hidden="true" />
                        Delete
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Desktop Table */}
            <div className="hidden sm:block overflow-x-auto rounded-card border border-tp-border bg-tp-surface shadow-card">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-tp-border bg-tp-surfaceAlt/60 text-[11px] font-semibold uppercase tracking-wider text-tp-muted">
                  <tr>
                    <th className="px-4 py-3">Date</th>
                    <th className="px-4 py-3">File</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Findings</th>
                    <th className="px-4 py-3">Resolved</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-tp-border">
                  {filteredScans.map((s) => {
                    return (
                      <tr key={s.id} className="hover:bg-tp-surfaceAlt/40 transition">
                        <td className="px-4 py-3 text-xs text-tp-muted whitespace-nowrap">
                          {new Date(s.created_at).toLocaleString()}
                        </td>
                        <td className="px-4 py-3">
                          <span className="font-mono text-xs font-semibold text-tp-ink">
                            {s.filename}
                          </span>
                          <span className="ml-2 rounded bg-tp-surfaceAlt px-1.5 py-0.5 font-mono text-[10px] text-tp-muted border border-tp-border">
                            {s.language}
                          </span>
                        </td>
                        <td className="px-4 py-3 text-xs capitalize text-tp-muted">{s.status}</td>
                        <td className="px-4 py-3 font-mono text-xs text-tp-ink">{s.summary.total}</td>
                        <td
                          className={`px-4 py-3 text-xs font-medium ${
                            s.status === 'failed'
                              ? 'text-red-600 dark:text-red-400'
                              : s.status === 'running' || s.status === 'queued'
                                ? 'text-tp-muted'
                                : 'text-tp-accent'
                          }`}
                        >
                          {formatResolution(s)}
                        </td>
                        <td className="px-4 py-3 text-right space-x-2 whitespace-nowrap">
                          <Link
                            to={`/scans/${s.id}`}
                            className="inline-flex items-center gap-1 rounded-btn border border-tp-border bg-tp-surface px-2.5 py-1 text-xs font-medium text-tp-ink hover:bg-tp-surfaceAlt transition"
                          >
                            <ExternalLink className="h-3 w-3 text-tp-muted" aria-hidden="true" />
                            Open
                          </Link>
                          <button
                            type="button"
                            onClick={() => deleteMut.mutate(s.id)}
                            aria-label={`Delete scan ${s.filename}`}
                            className="inline-flex items-center gap-1 rounded-btn border border-red-500/30 bg-red-500/10 px-2.5 py-1 text-xs font-medium text-red-700 dark:text-red-300 hover:bg-red-500/20 transition"
                          >
                            <Trash2 className="h-3 w-3" aria-hidden="true" />
                            Delete
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>

      <section className="space-y-3">
        <div className="flex items-center gap-2">
          <Shield className="h-4 w-4 text-tp-accent" aria-hidden="true" />
          <h2 className="font-display text-base font-bold text-tp-ink">Security Audit Log</h2>
        </div>

        {/* Mobile Audit Cards */}
        <div className="space-y-2 sm:hidden">
          {(auditQuery.data ?? []).map((ev) => (
            <div
              key={ev.id}
              className="rounded-card border border-tp-border bg-tp-surface p-3 shadow-card space-y-1 text-xs"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono font-semibold text-tp-ink">{ev.event}</span>
                <span className="text-[10px] text-tp-muted">
                  {new Date(ev.created_at).toLocaleString()}
                </span>
              </div>
              <div className="font-mono text-[11px] text-tp-muted break-all">
                {JSON.stringify(ev.detail)}
              </div>
            </div>
          ))}
        </div>

        {/* Desktop Audit Table */}
        <div className="hidden sm:block overflow-x-auto rounded-card border border-tp-border bg-tp-surface shadow-card">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-tp-border bg-tp-surfaceAlt/60 text-[11px] font-semibold uppercase tracking-wider text-tp-muted">
              <tr>
                <th className="px-4 py-2.5">Timestamp</th>
                <th className="px-4 py-2.5">Event</th>
                <th className="px-4 py-2.5">Metadata</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-tp-border">
              {(auditQuery.data ?? []).map((ev) => (
                <tr key={ev.id} className="hover:bg-tp-surfaceAlt/30">
                  <td className="px-4 py-2.5 text-tp-muted whitespace-nowrap">
                    {new Date(ev.created_at).toLocaleString()}
                  </td>
                  <td className="px-4 py-2.5 font-mono font-medium text-tp-ink">{ev.event}</td>
                  <td className="px-4 py-2.5 font-mono text-tp-muted break-all">
                    {JSON.stringify(ev.detail)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
