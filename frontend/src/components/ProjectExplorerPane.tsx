import { useMemo, useState } from 'react';
import {
  CheckCircle2,
  Download,
  FileArchive,
  FileCode2,
  FolderOpen,
  Loader2,
  Play,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import type { ProjectFileItem, SkippedFileInfo } from '../utils/projectIngestion';

interface ProjectExplorerPaneProps {
  projectName: string;
  sourceType: 'folder' | 'zip';
  files: ProjectFileItem[];
  skipped: SkippedFileInfo[];
  activeFileId: string | null;
  batchBusy: boolean;
  onSelectFile: (fileId: string) => void;
  onToggleFileSelected: (fileId: string) => void;
  onSetAllSelected: (selected: boolean) => void;
  onScanSelected: () => void;
  onExportProjectZip: () => void;
  onCloseProject: () => void;
}

export function ProjectExplorerPane({
  projectName,
  sourceType,
  files,
  skipped,
  activeFileId,
  batchBusy,
  onSelectFile,
  onToggleFileSelected,
  onSetAllSelected,
  onScanSelected,
  onExportProjectZip,
  onCloseProject,
}: ProjectExplorerPaneProps) {
  const [filter, setFilter] = useState('');
  const [skippedOpen, setSkippedOpen] = useState(false);

  const filteredFiles = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return files;
    return files.filter((f) => f.relativePath.toLowerCase().includes(q));
  }, [files, filter]);

  const selectedCount = useMemo(() => files.filter((f) => f.selected).length, [files]);
  const hasPatchedFiles = useMemo(() => files.some((f) => f.patchedCode !== null), [files]);

  const totalOpenRisks = useMemo(
    () =>
      files.reduce((acc, f) => {
        if (f.totalFindings === null) return acc;
        const resolved = f.resolvedFindings ?? 0;
        return acc + Math.max(0, f.totalFindings - resolved);
      }, 0),
    [files]
  );

  return (
    <aside
      aria-label="Project file explorer"
      className="w-full lg:w-64 xl:w-72 shrink-0 border-b lg:border-b-0 lg:border-r border-tp-border bg-tp-surfaceAlt/35 flex flex-col max-h-[340px] lg:max-h-[calc(100vh-56px)]"
    >
      {/* Project Header */}
      <div className="flex items-center justify-between gap-2 border-b border-tp-border bg-tp-surface px-3 py-2.5">
        <div className="flex items-center gap-2 min-w-0">
          {sourceType === 'zip' ? (
            <FileArchive className="h-4 w-4 text-tp-accent shrink-0" aria-hidden="true" />
          ) : (
            <FolderOpen className="h-4 w-4 text-tp-accent shrink-0" aria-hidden="true" />
          )}
          <div className="min-w-0">
            <div className="truncate font-display text-xs font-bold text-tp-ink" title={projectName}>
              {projectName}
            </div>
            <div className="text-[10px] text-tp-muted">
              {files.length} source file{files.length === 1 ? '' : 's'}
              {totalOpenRisks > 0 ? ` · ${totalOpenRisks} open risk(s)` : ''}
            </div>
          </div>
        </div>
        <button
          type="button"
          onClick={onCloseProject}
          aria-label="Close project explorer"
          title="Close project"
          className="rounded-btn p-1 text-tp-subtle hover:bg-tp-surfaceAlt hover:text-tp-ink transition"
        >
          <X className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      </div>

      {/* Filter & Batch Controls */}
      <div className="border-b border-tp-border p-2.5 space-y-2">
        <div className="relative">
          <Search
            className="absolute left-2.5 top-1/2 h-3 w-3 -translate-y-1/2 text-tp-subtle"
            aria-hidden="true"
          />
          <input
            type="search"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Search files…"
            aria-label="Filter project files"
            className="w-full rounded-btn border border-tp-border bg-tp-surface pl-7 pr-2.5 py-1 text-xs text-tp-ink placeholder-tp-subtle focus:border-tp-borderStrong focus:outline-none"
          />
        </div>

        <div className="flex items-center justify-between text-[11px] text-tp-muted">
          <span>
            {selectedCount}/{files.length} selected
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onSetAllSelected(true)}
              className="hover:text-tp-ink underline"
            >
              All
            </button>
            <button
              type="button"
              onClick={() => onSetAllSelected(false)}
              className="hover:text-tp-ink underline"
            >
              None
            </button>
          </div>
        </div>

        <button
          type="button"
          onClick={onScanSelected}
          disabled={batchBusy || selectedCount === 0}
          className="w-full inline-flex items-center justify-center gap-1.5 rounded-btn bg-tp-primary px-3 py-1.5 text-xs font-semibold text-tp-primaryInk hover:opacity-90 transition disabled:opacity-40"
        >
          {batchBusy ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
          ) : (
            <Play className="h-3 w-3 fill-current" aria-hidden="true" />
          )}
          {batchBusy ? 'Scanning batch…' : `Scan Selected (${selectedCount})`}
        </button>
      </div>

      {/* Scrollable File Tree List */}
      <div className="flex-1 overflow-y-auto divide-y divide-tp-border/50">
        {filteredFiles.length === 0 ? (
          <div className="p-4 text-center text-xs text-tp-muted">No matching source files.</div>
        ) : (
          filteredFiles.map((file) => {
            const isActive = file.id === activeFileId;
            const slashIdx = file.relativePath.lastIndexOf('/');
            const dir = slashIdx >= 0 ? file.relativePath.slice(0, slashIdx) : '';
            const openCount =
              file.totalFindings !== null
                ? Math.max(0, file.totalFindings - (file.resolvedFindings ?? 0))
                : null;
            const isRunning = file.scanStatus === 'queued' || file.scanStatus === 'running';

            return (
              <div
                key={file.id}
                className={`flex items-center gap-2 px-2.5 py-2 text-xs transition ${
                  isActive
                    ? 'bg-tp-surface border-l-2 border-l-tp-ink font-semibold'
                    : 'hover:bg-tp-surface/70'
                }`}
              >
                <input
                  type="checkbox"
                  checked={file.selected}
                  onChange={() => onToggleFileSelected(file.id)}
                  aria-label={`Select ${file.relativePath} for batch scan`}
                  className="rounded border-tp-borderStrong accent-tp-accent shrink-0"
                />
                <button
                  type="button"
                  onClick={() => onSelectFile(file.id)}
                  className="flex-1 min-w-0 text-left flex items-center justify-between gap-1.5"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <FileCode2 className="h-3.5 w-3.5 text-tp-muted shrink-0" aria-hidden="true" />
                      <span className="truncate font-mono text-[11.5px] text-tp-ink">
                        {file.name}
                      </span>
                    </div>
                    {dir && (
                      <div className="truncate pl-5 font-mono text-[10px] text-tp-subtle">
                        {dir}
                      </div>
                    )}
                  </div>

                  <div className="shrink-0">
                    {isRunning && (
                      <Loader2
                        className="h-3.5 w-3.5 animate-spin text-tp-muted"
                        aria-label="Scanning"
                      />
                    )}
                    {!isRunning && openCount !== null && openCount > 0 && (
                      <span className="inline-flex items-center gap-0.5 rounded-full bg-red-500/10 border border-red-500/30 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-red-700 dark:text-red-300">
                        <ShieldAlert className="h-2.5 w-2.5" aria-hidden="true" />
                        {openCount}
                      </span>
                    )}
                    {!isRunning && openCount === 0 && file.scanStatus === 'completed' && (
                      <CheckCircle2
                        className="h-3.5 w-3.5 text-tp-accent"
                        aria-label="Clean or verified"
                      />
                    )}
                  </div>
                </button>
              </div>
            );
          })
        )}
      </div>

      {/* Skipped notice + Zip Export */}
      {(skipped.length > 0 || hasPatchedFiles) && (
        <div className="border-t border-tp-border bg-tp-surface p-2.5 space-y-2">
          {skipped.length > 0 && (
            <div>
              <button
                type="button"
                onClick={() => setSkippedOpen((v) => !v)}
                className="text-[11px] text-tp-muted hover:text-tp-ink underline"
              >
                {skippedOpen ? 'Hide' : 'Show'} {skipped.length} skipped file(s)
              </button>
              {skippedOpen && (
                <ul className="mt-1.5 max-h-24 overflow-y-auto space-y-1 text-[10px] text-tp-subtle">
                  {skipped.slice(0, 25).map((s, idx) => (
                    <li key={idx} className="truncate" title={`${s.path}: ${s.reason}`}>
                      <span className="font-mono text-tp-muted">{s.path}</span> — {s.reason}
                    </li>
                  ))}
                  {skipped.length > 25 && (
                    <li>…and {skipped.length - 25} more skipped entries.</li>
                  )}
                </ul>
              )}
            </div>
          )}

          {hasPatchedFiles && (
            <button
              type="button"
              onClick={onExportProjectZip}
              className="w-full inline-flex items-center justify-center gap-1.5 rounded-btn border border-tp-accent/40 bg-tp-accent/10 px-3 py-1.5 text-xs font-semibold text-tp-accent hover:bg-tp-accent/15 transition"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Export Fixed .zip
            </button>
          )}
        </div>
      )}
    </aside>
  );
}
