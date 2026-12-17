import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useParams } from 'react-router-dom';
import {
  AlertCircle,
  CheckCircle2,
  FileArchive,
  FileWarning,
  FolderOpen,
  Loader2,
  ShieldCheck,
  Sparkles,
  Upload,
} from 'lucide-react';
import { api, ApiError } from '../api/client';
import { CodeEditorPane } from '../components/CodeEditorPane';
import { ExplainPanel } from '../components/ExplainPanel';
import { FindingsPanel } from '../components/FindingsPanel';
import { FixPanel } from '../components/FixPanel';
import { ProjectExplorerPane } from '../components/ProjectExplorerPane';
import { StatusTimeline } from '../components/StatusTimeline';
import { VerifyPanel } from '../components/VerifyPanel';

const ReportPanel = lazy(() =>
  import('../components/ReportPanel').then((m) => ({ default: m.ReportPanel }))
);
import type { Finding } from '../types/api';
import {
  exportProjectAsZip,
  ingestDataTransfer,
  ingestFileList,
  ingestSingleFile,
  ingestZipFile,
  type IngestionResult,
  type ProjectFileItem,
  type SkippedFileInfo,
} from '../utils/projectIngestion';

type RightTab = 'findings' | 'explain' | 'fix' | 'verify' | 'report';

interface WorkspacePageProps {
  llmProvider: string;
  initialDemoSample?: boolean;
  onConsumedDemoSample?: () => void;
}

const BATCH_MAX_FILES = 20;
const BATCH_MAX_BYTES = 160_000;

export function WorkspacePage({
  llmProvider,
  initialDemoSample = false,
  onConsumedDemoSample,
}: WorkspacePageProps) {
  const { scanId: routeScanId } = useParams<{ scanId: string }>();
  const queryClient = useQueryClient();

  const [filename, setFilename] = useState('app.py');
  const [language, setLanguage] = useState('auto');
  const [code, setCode] = useState('');
  const [viewMode, setViewMode] = useState<'original' | 'patched'>('original');
  const [useAi, setUseAi] = useState(llmProvider !== 'none');
  const [activeScanId, setActiveScanId] = useState<string | null>(routeScanId ?? null);
  const [activeTab, setActiveTab] = useState<RightTab>('findings');
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [jumpLine, setJumpLine] = useState<number | null>(null);
  const [severityFilter, setSeverityFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [actionBusy, setActionBusy] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [liveCheck, setLiveCheck] = useState<import('../types/api').LiveCheckResponse | null>(null);

  // Multi-file Folder / ZIP Project state
  const [projectName, setProjectName] = useState<string>('');
  const [projectType, setProjectType] = useState<'folder' | 'zip' | null>(null);
  const [projectFiles, setProjectFiles] = useState<ProjectFileItem[]>([]);
  const [skippedFiles, setSkippedFiles] = useState<SkippedFileInfo[]>([]);
  const [activeFileId, setActiveFileId] = useState<string | null>(null);
  const [explorerOpen, setExplorerOpen] = useState(true);
  const [batchBusy, setBatchBusy] = useState(false);

  const quickFolderRef = useRef<HTMLInputElement | null>(null);
  const quickZipRef = useRef<HTMLInputElement | null>(null);
  const quickFileRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (quickFolderRef.current) {
      quickFolderRef.current.setAttribute('webkitdirectory', '');
      quickFolderRef.current.setAttribute('directory', '');
    }
  }, []);

  useEffect(() => {
    if (!code.trim() || viewMode === 'patched') {
      setLiveCheck(null);
      return;
    }
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      void api
        .liveCheck(filename || 'submission.py', language, code, controller.signal)
        .then((res) => setLiveCheck(res))
        .catch(() => {
          /* ignore transient/aborted live-check errors while typing */
        });
    }, 450);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [code, filename, language, viewMode]);

  const handleDownloadCorrected = async () => {
    if (!activeScanId) return;
    const res = await fetch(`/api/scans/${encodeURIComponent(activeScanId)}/download`, {
      credentials: 'include',
    });
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename.startsWith('fixed_') ? filename : `fixed_${filename}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const prevRouteScanIdRef = useRef<string | undefined>(routeScanId);

  useEffect(() => {
    if (routeScanId) {
      setActiveScanId(routeScanId);
      setViewMode('original');
      setSelectedFindingId(null);
      setSeverityFilter('');
      setStatusFilter('');
      setActiveTab('findings');
      setScanError(null);
    } else if (prevRouteScanIdRef.current) {
      setActiveScanId(null);
      setSelectedFindingId(null);
      setScanError(null);
      setActiveTab('findings');
    }
    prevRouteScanIdRef.current = routeScanId;
  }, [routeScanId]);

  const samplesQuery = useQuery({
    queryKey: ['samples'],
    queryFn: () => api.listSamples(),
    staleTime: 5 * 60_000,
  });

  const languagesQuery = useQuery({
    queryKey: ['languages'],
    queryFn: () => api.listLanguages(),
    staleTime: 5 * 60_000,
  });

  const languages = useMemo(() => languagesQuery.data ?? [], [languagesQuery.data]);

  const applyIngestionResult = useCallback((result: IngestionResult) => {
    setScanError(null);
    if (result.files.length === 0) {
      setScanError(
        result.skipped.length > 0
          ? `No scannable source files found (${result.skipped.length} non-code or restricted files skipped).`
          : 'No readable source files found in selection.'
      );
      return;
    }

    if (result.sourceType === 'file' && result.files.length === 1) {
      const only = result.files[0];
      setProjectType(null);
      setProjectName('');
      setProjectFiles([]);
      setSkippedFiles([]);
      setActiveFileId(null);
      setFilename(only.name);
      setLanguage(only.language);
      setCode(only.code);
      setViewMode('original');
      setActiveScanId(null);
      setSelectedFindingId(null);
      setActiveTab('findings');
      return;
    }

    const first = result.files[0];
    setProjectType(result.sourceType === 'zip' ? 'zip' : 'folder');
    setProjectName(result.projectName);
    setProjectFiles(result.files);
    setSkippedFiles(result.skipped);
    setActiveFileId(first.id);
    setExplorerOpen(true);
    setFilename(first.name);
    setLanguage(first.language);
    setCode(first.code);
    setViewMode('original');
    setActiveScanId(null);
    setSelectedFindingId(null);
    setActiveTab('findings');
  }, []);

  const handleUploadSingleFile = useCallback(
    async (file: File) => {
      try {
        const res = await ingestSingleFile(file, languages);
        applyIngestionResult(res);
      } catch (err) {
        setScanError(err instanceof Error ? err.message : 'Failed to read file');
      }
    },
    [languages, applyIngestionResult]
  );

  const handleUploadFolder = useCallback(
    async (fileList: FileList) => {
      try {
        const res = await ingestFileList(fileList, languages);
        applyIngestionResult(res);
      } catch (err) {
        setScanError(err instanceof Error ? err.message : 'Failed to read folder');
      }
    },
    [languages, applyIngestionResult]
  );

  const handleUploadZip = useCallback(
    async (file: File) => {
      try {
        const res = await ingestZipFile(file, languages);
        applyIngestionResult(res);
      } catch (err) {
        setScanError(err instanceof Error ? err.message : 'Failed to unpack ZIP archive');
      }
    },
    [languages, applyIngestionResult]
  );

  const handleDropTransfer = useCallback(
    async (transfer: DataTransfer) => {
      try {
        const res = await ingestDataTransfer(transfer, languages);
        if (res) applyIngestionResult(res);
      } catch (err) {
        setScanError(err instanceof Error ? err.message : 'Failed to read dropped item');
      }
    },
    [languages, applyIngestionResult]
  );

  const handleLoadSample = useCallback(
    async (sampleId: string) => {
      setScanError(null);
      const sample = await api.getSample(sampleId);
      const ext = languages.find((l) => l.id === sample.language)?.default_ext ?? '.py';
      setProjectType(null);
      setProjectName('');
      setProjectFiles([]);
      setSkippedFiles([]);
      setActiveFileId(null);
      setFilename(`${sample.id}${ext}`);
      setLanguage(sample.language);
      setCode(sample.code);
      setViewMode('original');
      setActiveScanId(null);
      setSelectedFindingId(null);
      setActiveTab('findings');
    },
    [languages]
  );

  useEffect(() => {
    if (initialDemoSample) {
      void handleLoadSample('vuln_app').then(() => {
        onConsumedDemoSample?.();
      });
    }
  }, [initialDemoSample, onConsumedDemoSample, handleLoadSample]);

  const scanQuery = useQuery({
    queryKey: ['scan', activeScanId],
    queryFn: () => api.getScan(activeScanId!),
    enabled: Boolean(activeScanId),
    refetchInterval: (q) => {
      const st = q.state.data?.status;
      return st === 'queued' || st === 'running' ? 750 : false;
    },
  });

  const scan = scanQuery.data ?? null;
  const isScanning =
    Boolean(activeScanId) &&
    (scanQuery.isLoading || scan?.status === 'queued' || scan?.status === 'running');

  const codeQuery = useQuery({
    queryKey: ['scan-code', activeScanId],
    queryFn: () => api.getScanCode(activeScanId!),
    enabled: Boolean(activeScanId && routeScanId),
  });

  useEffect(() => {
    if (codeQuery.data?.code && routeScanId) {
      setCode(codeQuery.data.code);
    }
  }, [codeQuery.data, routeScanId]);

  useEffect(() => {
    if (scan?.filename && routeScanId) {
      setFilename(scan.filename);
    }
    if (scan?.language && routeScanId) {
      setLanguage(scan.language);
    }
  }, [scan?.filename, scan?.language, routeScanId]);

  const patchedQuery = useQuery({
    queryKey: ['scan-patched', activeScanId, scan?.patched_sha256],
    queryFn: () => api.getScanPatched(activeScanId!),
    enabled: Boolean(activeScanId && scan?.status === 'completed'),
  });

  const findingsQuery = useQuery({
    queryKey: ['findings', activeScanId, severityFilter, statusFilter],
    queryFn: () => api.listFindings(activeScanId!, severityFilter, statusFilter),
    enabled: Boolean(activeScanId && scan?.status === 'completed'),
  });

  const findings = useMemo(() => findingsQuery.data ?? [], [findingsQuery.data]);
  const selectedFinding = useMemo(
    () => findings.find((f) => f.id === selectedFindingId) ?? findings[0] ?? null,
    [findings, selectedFindingId]
  );

  // Sync active scan status & patched code back into projectFiles when in project mode
  useEffect(() => {
    if (!activeFileId || !scan) return;
    setProjectFiles((prev) =>
      prev.map((f) => {
        if (f.id !== activeFileId || f.scanId !== scan.id) return f;
        const nextPatched =
          patchedQuery.data?.code && patchedQuery.data.code !== f.code
            ? patchedQuery.data.code
            : f.patchedCode;
        if (
          f.scanStatus === scan.status &&
          f.totalFindings === scan.summary.total &&
          f.resolvedFindings === scan.summary.resolved &&
          f.patchedCode === nextPatched
        ) {
          return f;
        }
        return {
          ...f,
          scanStatus: scan.status,
          totalFindings: scan.summary.total,
          resolvedFindings: scan.summary.resolved,
          patchedCode: nextPatched,
        };
      })
    );
  }, [activeFileId, scan, patchedQuery.data?.code]);

  // Poll pending batch scans inside projectFiles
  const hasRunningProjectScans = useMemo(
    () => projectFiles.some((f) => f.scanStatus === 'queued' || f.scanStatus === 'running'),
    [projectFiles]
  );

  useEffect(() => {
    if (!hasRunningProjectScans) return;
    const timer = window.setInterval(() => {
      const pending = projectFiles.filter(
        (f) => f.scanId && (f.scanStatus === 'queued' || f.scanStatus === 'running')
      );
      if (pending.length === 0) return;
      void Promise.all(
        pending.map(async (f) => {
          try {
            const s = await api.getScan(f.scanId!);
            return { id: f.id, scan: s };
          } catch {
            return null;
          }
        })
      ).then((results) => {
        const map = new Map(results.filter(Boolean).map((r) => [r!.id, r!.scan]));
        if (map.size === 0) return;
        setProjectFiles((prev) =>
          prev.map((f) => {
            const s = map.get(f.id);
            if (!s) return f;
            return {
              ...f,
              scanStatus: s.status,
              totalFindings: s.summary.total,
              resolvedFindings: s.summary.resolved,
            };
          })
        );
      });
    }, 900);
    return () => window.clearInterval(timer);
  }, [hasRunningProjectScans, projectFiles]);

  const refreshScanData = async () => {
    void queryClient.invalidateQueries({ queryKey: ['scans-list'] });
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['scan', activeScanId] }),
      queryClient.invalidateQueries({ queryKey: ['scan-patched', activeScanId] }),
      queryClient.invalidateQueries({ queryKey: ['findings', activeScanId] }),
    ]);
  };

  const handleSelectProjectFile = (fileId: string) => {
    if (fileId === activeFileId) return;
    // Save current editor buffer back to active project file
    if (activeFileId) {
      setProjectFiles((prev) =>
        prev.map((f) =>
          f.id === activeFileId ? { ...f, code, name: filename, language } : f
        )
      );
    }
    const target = projectFiles.find((f) => f.id === fileId);
    if (!target) return;
    setActiveFileId(target.id);
    setFilename(target.name);
    setLanguage(target.language);
    setCode(target.code);
    setViewMode('original');
    setActiveScanId(target.scanId);
    setSelectedFindingId(null);
    setActiveTab('findings');
  };

  const handleStartScan = async () => {
    setScanError(null);
    setActionBusy(true);
    try {
      const created = await api.createScan(filename || 'submission.py', language, code, useAi);
      setActiveScanId(created.id);
      setSelectedFindingId(null);
      setActiveTab('findings');
      setViewMode('original');
      if (activeFileId) {
        setProjectFiles((prev) =>
          prev.map((f) =>
            f.id === activeFileId
              ? { ...f, code, scanId: created.id, scanStatus: 'queued', error: null }
              : f
          )
        );
      }
    } catch (err) {
      setScanError(err instanceof ApiError ? err.message : 'Failed to start scan');
    } finally {
      setActionBusy(false);
    }
  };

  const handleBatchScanSelected = async () => {
    const targets = projectFiles
      .map((f) => (f.id === activeFileId ? { ...f, code, name: filename, language } : f))
      .filter((f) => f.selected);
    if (targets.length === 0) return;

    setScanError(null);
    setBatchBusy(true);
    try {
      // Chunk into <= 20 files & <= 160 KB per request so BodySizeLimitMiddleware stays happy
      const chunks: ProjectFileItem[][] = [];
      let currentChunk: ProjectFileItem[] = [];
      let currentBytes = 0;

      for (const item of targets) {
        const bytes = item.sizeBytes + 200;
        if (
          currentChunk.length >= BATCH_MAX_FILES ||
          (currentChunk.length > 0 && currentBytes + bytes > BATCH_MAX_BYTES)
        ) {
          chunks.push(currentChunk);
          currentChunk = [];
          currentBytes = 0;
        }
        currentChunk.push(item);
        currentBytes += bytes;
      }
      if (currentChunk.length > 0) chunks.push(currentChunk);

      const scanAssignments = new Map<string, string>();
      for (const chunk of chunks) {
        const res = await api.createBatchScan(
          chunk.map((f) => ({ filename: f.name, language: f.language, code: f.code })),
          useAi
        );
        for (const created of res.created) {
          const orig = chunk[created.index];
          if (orig) {
            scanAssignments.set(orig.id, created.id);
          }
        }
      }

      setProjectFiles((prev) =>
        prev.map((f) => {
          const synced = f.id === activeFileId ? { ...f, code, name: filename, language } : f;
          const assignedId = scanAssignments.get(f.id);
          return assignedId
            ? { ...synced, scanId: assignedId, scanStatus: 'queued', error: null }
            : synced;
        })
      );

      if (activeFileId && scanAssignments.has(activeFileId)) {
        setActiveScanId(scanAssignments.get(activeFileId)!);
        setSelectedFindingId(null);
        setActiveTab('findings');
      } else {
        const firstId = targets[0]?.id;
        const firstScan = firstId ? scanAssignments.get(firstId) : null;
        if (firstId && firstScan) {
          setActiveFileId(firstId);
          setFilename(targets[0].name);
          setLanguage(targets[0].language);
          setCode(targets[0].code);
          setActiveScanId(firstScan);
        }
      }
      void queryClient.invalidateQueries({ queryKey: ['scans-list'] });
    } catch (err) {
      setScanError(err instanceof ApiError ? err.message : 'Batch scan failed');
    } finally {
      setBatchBusy(false);
    }
  };

  const handleSelectFinding = (f: Finding) => {
    setSelectedFindingId(f.id);
    setJumpLine(f.line);
    setActiveTab('explain');
  };

  const handleSelectByLine = (line: number) => {
    const match = findings.find((f) => f.line <= line && line <= (f.end_line || f.line));
    if (match) {
      setSelectedFindingId(match.id);
      setActiveTab('explain');
    }
  };

  const handleApproveFix = async (findingId: string, customDiff?: string) => {
    setScanError(null);
    setActionBusy(true);
    try {
      await api.approveFix(findingId, customDiff);
      setActiveTab('verify');
      await refreshScanData();
    } catch (err) {
      setScanError(err instanceof ApiError ? err.message : 'Verification failed');
    } finally {
      setActionBusy(false);
    }
  };

  const handleRejectFix = async (findingId: string) => {
    setActionBusy(true);
    try {
      await api.rejectFix(findingId);
      setActiveTab('explain');
      await refreshScanData();
    } finally {
      setActionBusy(false);
    }
  };

  const handleRegenerateFix = async (findingId: string) => {
    setActionBusy(true);
    try {
      await api.regenerateFix(findingId);
      await refreshScanData();
    } finally {
      setActionBusy(false);
    }
  };

  const handleRegenerateExplain = async (findingId: string) => {
    setActionBusy(true);
    try {
      await api.explainFinding(findingId);
      setActiveTab('explain');
      await refreshScanData();
    } finally {
      setActionBusy(false);
    }
  };

  const handleFalsePositive = async (findingId: string) => {
    setActionBusy(true);
    try {
      await api.markFalsePositive(findingId);
      setActiveTab('findings');
      await refreshScanData();
    } finally {
      setActionBusy(false);
    }
  };

  const handleApproveAll = async () => {
    if (!activeScanId) return;
    setActionBusy(true);
    try {
      await api.approveAllFixes(activeScanId);
      setActiveTab('report');
      await refreshScanData();
    } finally {
      setActionBusy(false);
    }
  };

  const tabs: { id: RightTab; label: string; badge?: number }[] = [
    { id: 'findings', label: 'Findings', badge: scan?.summary.total },
    { id: 'explain', label: 'Explain' },
    { id: 'fix', label: 'Fix' },
    { id: 'verify', label: 'Verify' },
    { id: 'report', label: 'Report' },
  ];

  const resolvedPct =
    scan && scan.summary.total > 0
      ? Math.round((scan.summary.resolved / scan.summary.total) * 100)
      : 0;

  const hasProject = projectType !== null && projectFiles.length > 0;

  return (
    <div className="tp-enter-up flex-1 flex flex-col max-w-[1680px] w-full mx-auto">
      {(scanError || (scan?.warnings && scan.warnings.length > 0)) && (
        <div className="px-4 sm:px-6 pt-3 space-y-2">
          {scanError && (
            <div
              role="alert"
              className="flex items-center justify-between rounded-btn border border-red-500/30 bg-red-500/10 px-4 py-2 text-xs text-red-700 dark:text-red-300"
            >
              <span className="flex items-center gap-2 font-medium">
                <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
                {scanError}
              </span>
              <button
                type="button"
                onClick={() => setScanError(null)}
                className="font-semibold underline"
              >
                Dismiss
              </button>
            </div>
          )}

          {scan?.warnings && scan.warnings.length > 0 && (
            <div className="flex items-center gap-2 rounded-btn border border-amber-500/30 bg-amber-500/10 px-4 py-2 text-xs text-amber-800 dark:text-amber-200">
              <FileWarning className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{scan.warnings.join(' · ')}</span>
            </div>
          )}
        </div>
      )}

      {/* Hidden quick-upload inputs for empty state */}
      <input
        ref={quickFileRef}
        type="file"
        className="hidden"
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) void handleUploadSingleFile(f);
          e.target.value = '';
        }}
      />
      <input
        ref={quickFolderRef}
        type="file"
        multiple
        className="hidden"
        onChange={(e) => {
          if (e.target.files && e.target.files.length > 0) {
            void handleUploadFolder(e.target.files);
          }
          e.target.value = '';
        }}
      />
      <input
        ref={quickZipRef}
        type="file"
        accept=".zip,application/zip"
        className="hidden"
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) void handleUploadZip(f);
          e.target.value = '';
        }}
      />

      {/* Edge-to-edge split workbench */}
      <div className="flex-1 grid grid-cols-1 lg:grid-cols-12 border-x border-tp-border bg-tp-surface min-h-[calc(100vh-56px)]">
        {/* Left: Optional Project Explorer + Code Canvas */}
        <section
          aria-label="Code editor workspace"
          className="lg:col-span-7 flex flex-col lg:flex-row border-b lg:border-b-0 lg:border-r border-tp-border min-h-[540px]"
        >
          {hasProject && explorerOpen && (
            <ProjectExplorerPane
              projectName={projectName}
              sourceType={projectType}
              files={projectFiles}
              skipped={skippedFiles}
              activeFileId={activeFileId}
              batchBusy={batchBusy}
              onSelectFile={handleSelectProjectFile}
              onToggleFileSelected={(id) =>
                setProjectFiles((prev) =>
                  prev.map((f) => (f.id === id ? { ...f, selected: !f.selected } : f))
                )
              }
              onSetAllSelected={(sel) =>
                setProjectFiles((prev) => prev.map((f) => ({ ...f, selected: sel })))
              }
              onScanSelected={() => void handleBatchScanSelected()}
              onExportProjectZip={() => void exportProjectAsZip(projectFiles, projectName)}
              onCloseProject={() => {
                setProjectType(null);
                setProjectFiles([]);
                setSkippedFiles([]);
                setActiveFileId(null);
              }}
            />
          )}

          <div className="flex-1 min-w-0 flex flex-col">
            <CodeEditorPane
              filename={filename}
              language={language}
              languages={languages}
              code={code}
              patchedCode={patchedQuery.data?.code ?? null}
              viewMode={viewMode}
              onViewModeChange={setViewMode}
              onCodeChange={setCode}
              onFilenameChange={setFilename}
              onLanguageChange={setLanguage}
              samples={samplesQuery.data ?? []}
              onLoadSample={(id) => void handleLoadSample(id)}
              onUploadSingleFile={(f) => void handleUploadSingleFile(f)}
              onUploadFolder={(fl) => void handleUploadFolder(fl)}
              onUploadZip={(f) => void handleUploadZip(f)}
              onDropTransfer={(dt) => void handleDropTransfer(dt)}
              hasProject={hasProject}
              explorerOpen={explorerOpen}
              onToggleExplorer={() => setExplorerOpen((v) => !v)}
              onScan={() => void handleStartScan()}
              scanning={actionBusy || isScanning}
              scan={scan}
              findings={findings}
              liveCheck={liveCheck}
              selectedFindingId={selectedFinding?.id ?? null}
              jumpLine={jumpLine}
              onSelectFindingByLine={handleSelectByLine}
              onDownloadCorrected={() => void handleDownloadCorrected()}
              llmProvider={llmProvider}
              useAi={useAi}
              onUseAiChange={setUseAi}
            />
          </div>
        </section>

        {/* Right: Inspection Studio */}
        <aside
          aria-label="Security inspection panel"
          className="lg:col-span-5 flex flex-col bg-tp-bg/60 min-h-[540px] lg:max-h-[calc(100vh-56px)]"
        >
          {/* Compact Remediation Progress Strip when scan completed */}
          {scan?.status === 'completed' && (
            <div className="flex items-center justify-between gap-4 border-b border-tp-border bg-tp-surface px-4 py-2.5">
              <div className="flex items-center gap-2 text-xs">
                <ShieldCheck className="h-4 w-4 text-tp-accent shrink-0" aria-hidden="true" />
                <span className="font-semibold text-tp-ink">
                  {scan.summary.resolved} of {scan.summary.total} resolved
                </span>
                <span className="text-tp-muted">({resolvedPct}%)</span>
              </div>
              <div className="h-1.5 w-32 overflow-hidden rounded-full bg-tp-surfaceAlt">
                <div
                  className="h-full rounded-full bg-tp-accent transition-all duration-300"
                  style={{ width: `${scan.summary.total > 0 ? resolvedPct : 100}%` }}
                />
              </div>
            </div>
          )}

          {/* Editorial Underline Tab Bar */}
          <div className="border-b border-tp-border bg-tp-surface px-4">
            <div className="flex gap-5 overflow-x-auto" role="tablist" aria-label="Inspection tabs">
              {tabs.map((tab) => {
                const isActive = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={isActive}
                    onClick={() => setActiveTab(tab.id)}
                    className={`relative flex items-center gap-1.5 py-3 text-xs font-semibold whitespace-nowrap transition ${
                      isActive ? 'text-tp-ink' : 'text-tp-muted hover:text-tp-ink'
                    }`}
                  >
                    <span>{tab.label}</span>
                    {tab.badge !== undefined && (
                      <span
                        className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] ${
                          isActive
                            ? 'bg-tp-primary text-tp-primaryInk'
                            : 'bg-tp-surfaceAlt text-tp-muted'
                        }`}
                      >
                        {tab.badge}
                      </span>
                    )}
                    {isActive && (
                      <span className="absolute bottom-0 left-0 right-0 h-0.5 rounded-full bg-tp-ink" />
                    )}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Panel Content */}
          <div className="flex-1 overflow-y-auto p-4 sm:p-5 space-y-4">
            {selectedFinding && (
              <StatusTimeline
                status={selectedFinding.status}
                verdict={selectedFinding.verification?.verdict}
              />
            )}

            {!activeScanId && !code.trim() && (
              <div className="rounded-card border border-tp-border bg-tp-surface p-7 text-center space-y-5 shadow-card">
                <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-full bg-tp-accent/10 text-tp-accent">
                  <Sparkles className="h-5 w-5" aria-hidden="true" />
                </div>
                <div className="space-y-1">
                  <h2 className="font-display text-sm font-bold text-tp-ink">
                    Paste code, upload a file/folder/zip, or load a sample.
                  </h2>
                  <p className="text-xs text-tp-muted max-w-sm mx-auto leading-relaxed">
                    Drag &amp; drop anything into the editor or choose an upload mode below.
                  </p>
                </div>

                <div className="flex flex-wrap items-center justify-center gap-2">
                  <button
                    type="button"
                    onClick={() => quickFileRef.current?.click()}
                    className="inline-flex items-center gap-1.5 rounded-btn border border-tp-border bg-tp-surfaceAlt/60 px-3 py-1.5 text-xs font-medium text-tp-ink hover:bg-tp-surfaceHover transition"
                  >
                    <Upload className="h-3.5 w-3.5 text-tp-muted" aria-hidden="true" />
                    Upload File
                  </button>
                  <button
                    type="button"
                    onClick={() => quickFolderRef.current?.click()}
                    className="inline-flex items-center gap-1.5 rounded-btn border border-tp-border bg-tp-surfaceAlt/60 px-3 py-1.5 text-xs font-medium text-tp-ink hover:bg-tp-surfaceHover transition"
                  >
                    <FolderOpen className="h-3.5 w-3.5 text-tp-accent" aria-hidden="true" />
                    Upload Folder
                  </button>
                  <button
                    type="button"
                    onClick={() => quickZipRef.current?.click()}
                    className="inline-flex items-center gap-1.5 rounded-btn border border-tp-border bg-tp-surfaceAlt/60 px-3 py-1.5 text-xs font-medium text-tp-ink hover:bg-tp-surfaceHover transition"
                  >
                    <FileArchive className="h-3.5 w-3.5 text-tp-accent" aria-hidden="true" />
                    Upload .zip
                  </button>
                </div>

                <div className="border-t border-tp-border pt-4">
                  <div className="text-[11px] font-medium text-tp-muted mb-2">
                    Or try a built-in vulnerable sample:
                  </div>
                  <div className="flex flex-wrap items-center justify-center gap-2">
                    {(samplesQuery.data ?? []).slice(0, 3).map((s) => (
                      <button
                        key={s.id}
                        type="button"
                        onClick={() => void handleLoadSample(s.id)}
                        className="rounded-btn border border-tp-border bg-tp-surface px-3 py-1.5 text-xs font-medium text-tp-ink hover:bg-tp-surfaceAlt transition"
                      >
                        {s.name}
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {!activeScanId && code.trim() && !isScanning && (
              <div className="rounded-card border border-tp-border bg-tp-surface p-6 text-center space-y-3 shadow-card">
                <CheckCircle2 className="mx-auto h-7 w-7 text-tp-accent" aria-hidden="true" />
                <div className="space-y-1">
                  <div className="font-display text-sm font-bold text-tp-ink">
                    Ready to audit {filename}
                  </div>
                  <p className="text-xs text-tp-muted">
                    {hasProject
                      ? 'Scan this file individually or use Scan Selected in the left file explorer.'
                      : 'Click Scan Code in the toolbar to run static analysis and generate verified fixes.'}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => void handleStartScan()}
                  disabled={actionBusy}
                  className="inline-flex items-center gap-1.5 rounded-btn bg-tp-primary px-4 py-2 text-xs font-semibold text-tp-primaryInk hover:opacity-90 transition"
                >
                  Run Security Scan
                </button>
              </div>
            )}

            {isScanning && (
              <div className="rounded-card border border-tp-border bg-tp-surface p-8 text-center space-y-3 shadow-card">
                <Loader2
                  className="mx-auto h-6 w-6 animate-spin text-tp-accent"
                  aria-hidden="true"
                />
                <div className="font-display text-sm font-bold text-tp-ink">
                  {routeScanId && scanQuery.isLoading
                    ? 'Loading saved scan…'
                    : 'Running static analysis pipeline…'}
                </div>
                {!(routeScanId && scanQuery.isLoading) && (
                  <div className="text-xs text-tp-muted">
                    Stage:{' '}
                    <span className="font-mono font-medium text-tp-ink">
                      {scan?.stage ?? 'queued'}
                    </span>{' '}
                    (Validating → Analysing → Explaining → Preparing fixes)
                  </div>
                )}
              </div>
            )}

            {activeScanId && scan?.status === 'completed' && (
              <>
                {activeTab === 'findings' && (
                  <FindingsPanel
                    summary={scan.summary}
                    findings={findings}
                    loading={
                      findingsQuery.isLoading || (findingsQuery.isFetching && !findingsQuery.data)
                    }
                    selectedFindingId={selectedFinding?.id ?? null}
                    severityFilter={severityFilter}
                    statusFilter={statusFilter}
                    onSeverityFilterChange={setSeverityFilter}
                    onStatusFilterChange={setStatusFilter}
                    onSelectFinding={handleSelectFinding}
                    onApproveAll={handleApproveAll}
                    approvingAll={actionBusy}
                  />
                )}
                {activeTab === 'explain' && (
                  <ExplainPanel
                    finding={selectedFinding}
                    onRegenerateExplain={handleRegenerateExplain}
                    onMarkFalsePositive={handleFalsePositive}
                    onGoToFix={() => setActiveTab('fix')}
                    busy={actionBusy}
                  />
                )}
                {activeTab === 'fix' && (
                  <FixPanel
                    finding={selectedFinding}
                    findings={findings}
                    sourceCode={patchedQuery.data?.code ?? code}
                    originalCode={code}
                    patchedCode={patchedQuery.data?.code ?? null}
                    onApprove={handleApproveFix}
                    onApproveAll={() => void handleApproveAll()}
                    onReject={handleRejectFix}
                    onRegenerate={handleRegenerateFix}
                    onSelectFinding={(f) => {
                      setSelectedFindingId(f.id);
                      setJumpLine(f.line);
                    }}
                    busy={actionBusy}
                  />
                )}
                {activeTab === 'verify' && (
                  <VerifyPanel
                    finding={selectedFinding}
                    onExplainAgain={handleRegenerateExplain}
                    onGoToReport={() => setActiveTab('report')}
                  />
                )}
                {activeTab === 'report' && (
                  <Suspense
                    fallback={
                      <div className="rounded-card border border-tp-border bg-tp-surface p-8 text-center text-xs text-tp-muted">
                        Loading report view…
                      </div>
                    }
                  >
                    <ReportPanel
                      scan={scan}
                      findings={findings}
                      hasCorrectedCode={Boolean(
                        patchedQuery.data?.code && patchedQuery.data.code !== code
                      )}
                      onDownloadCorrected={handleDownloadCorrected}
                    />
                  </Suspense>
                )}
              </>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}
