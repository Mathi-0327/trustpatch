import { parseUnifiedDiffRows, type DiffRow } from '../utils/diffUtils';

interface DiffViewerProps {
  diff?: string;
  rows?: DiffRow[];
  hideHeader?: boolean;
}

export function DiffViewer({ diff = '', rows: providedRows, hideHeader = false }: DiffViewerProps) {
  const rows = providedRows ?? parseUnifiedDiffRows(diff);
  if (rows.length === 0) {
    return (
      <pre className="rounded-card border border-tp-border bg-tp-surface p-3 font-mono text-xs text-tp-ink overflow-x-auto">
        {diff}
      </pre>
    );
  }

  return (
    <div
      className="rounded-card border border-tp-border bg-tp-surface overflow-x-auto font-mono text-xs shadow-card"
      role="region"
      aria-label="Side by side patch diff"
    >
      {!hideHeader && (
        <div className="hidden sm:grid sm:grid-cols-2 border-b border-tp-border bg-tp-surfaceAlt text-[11px] font-sans font-semibold text-tp-muted">
          <div className="px-3 py-2 border-r border-tp-border">Before (Original)</div>
          <div className="px-3 py-2">After (Proposed Patch)</div>
        </div>
      )}
      <div className="divide-y divide-tp-border/60">
        {rows.map((row, idx) => (
          <div key={idx} className="grid grid-cols-1 sm:grid-cols-2">
            {/* On mobile, omit empty filler cells and show context once; on sm+ show aligned 2-col */}
            <div
              className={`flex gap-2.5 px-2.5 py-1.5 sm:border-r border-tp-border overflow-x-auto whitespace-pre ${
                row.leftKind === 'del'
                  ? 'bg-red-500/10 text-red-800 dark:text-red-200'
                  : row.leftKind === 'empty'
                    ? 'hidden sm:flex bg-tp-surfaceAlt/60 text-tp-subtle'
                    : 'text-tp-ink'
              }`}
            >
              <span className="w-7 shrink-0 select-none text-right text-tp-subtle">
                {row.leftNum ?? ''}
              </span>
              <span>{row.leftKind === 'del' ? `- ${row.leftText}` : row.leftText}</span>
            </div>
            <div
              className={`flex gap-2.5 px-2.5 py-1.5 overflow-x-auto whitespace-pre ${
                row.rightKind === 'add'
                  ? 'bg-emerald-500/10 text-emerald-800 dark:text-emerald-200'
                  : row.rightKind === 'empty'
                    ? 'hidden sm:flex bg-tp-surfaceAlt/60 text-tp-subtle'
                    : row.leftKind === 'ctx'
                      ? 'hidden sm:flex text-tp-ink'
                      : 'text-tp-ink'
              }`}
            >
              <span className="w-7 shrink-0 select-none text-right text-tp-subtle">
                {row.rightNum ?? ''}
              </span>
              <span>{row.rightKind === 'add' ? `+ ${row.rightText}` : row.rightText}</span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
