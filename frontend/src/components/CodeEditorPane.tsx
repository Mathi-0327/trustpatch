import { useEffect, useRef, useState } from 'react';
import Editor, { type OnMount } from '@monaco-editor/react';
import type * as Monaco from 'monaco-editor';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  Download,
  FileArchive,
  FileCode2,
  FolderOpen,
  FolderTree,
  Lock,
  Play,
  Shield,
  Sparkles,
  Upload,
} from 'lucide-react';
import { useTheme } from '../context/ThemeContext';
import type { Finding, LanguageOption, LiveCheckResponse, SampleInfo, Scan } from '../types/api';

interface CodeEditorPaneProps {
  filename: string;
  language: string;
  languages: LanguageOption[];
  code: string;
  patchedCode: string | null;
  viewMode: 'original' | 'patched';
  onViewModeChange: (mode: 'original' | 'patched') => void;
  onCodeChange: (nextCode: string) => void;
  onFilenameChange: (name: string) => void;
  onLanguageChange: (lang: string) => void;
  samples: SampleInfo[];
  onLoadSample: (sampleId: string) => void;
  onUploadSingleFile: (file: File) => void;
  onUploadFolder: (files: FileList) => void;
  onUploadZip: (file: File) => void;
  onDropTransfer: (transfer: DataTransfer) => void;
  hasProject: boolean;
  explorerOpen: boolean;
  onToggleExplorer: () => void;
  onScan: () => void;
  scanning: boolean;
  scan: Scan | null;
  findings: Finding[];
  liveCheck: LiveCheckResponse | null;
  selectedFindingId: string | null;
  jumpLine: number | null;
  onSelectFindingByLine: (line: number) => void;
  onDownloadCorrected: () => void;
  llmProvider: string;
  useAi: boolean;
  onUseAiChange: (v: boolean) => void;
}

const DEFAULT_LANGUAGE_OPTIONS: LanguageOption[] = [
  { id: 'python', label: 'Python', default_ext: '.py', extensions: ['.py'], monaco_id: 'python' },
  {
    id: 'javascript',
    label: 'JavaScript',
    default_ext: '.js',
    extensions: ['.js', '.jsx'],
    monaco_id: 'javascript',
  },
  {
    id: 'typescript',
    label: 'TypeScript',
    default_ext: '.ts',
    extensions: ['.ts', '.tsx'],
    monaco_id: 'typescript',
  },
  { id: 'java', label: 'Java', default_ext: '.java', extensions: ['.java'], monaco_id: 'java' },
  { id: 'go', label: 'Go', default_ext: '.go', extensions: ['.go'], monaco_id: 'go' },
  { id: 'c', label: 'C', default_ext: '.c', extensions: ['.c', '.h'], monaco_id: 'c' },
  { id: 'cpp', label: 'C++', default_ext: '.cpp', extensions: ['.cpp', '.hpp'], monaco_id: 'cpp' },
  { id: 'csharp', label: 'C#', default_ext: '.cs', extensions: ['.cs'], monaco_id: 'csharp' },
  { id: 'php', label: 'PHP', default_ext: '.php', extensions: ['.php'], monaco_id: 'php' },
  { id: 'ruby', label: 'Ruby', default_ext: '.rb', extensions: ['.rb'], monaco_id: 'ruby' },
  { id: 'rust', label: 'Rust', default_ext: '.rs', extensions: ['.rs'], monaco_id: 'rust' },
  { id: 'sql', label: 'SQL', default_ext: '.sql', extensions: ['.sql'], monaco_id: 'sql' },
  { id: 'shell', label: 'Shell / Bash', default_ext: '.sh', extensions: ['.sh'], monaco_id: 'shell' },
  { id: 'yaml', label: 'YAML / Config', default_ext: '.yml', extensions: ['.yml', '.yaml'], monaco_id: 'yaml' },
  { id: 'other', label: 'Generic / Other', default_ext: '.txt', extensions: ['.txt'], monaco_id: 'plaintext' },
];

export function CodeEditorPane({
  filename,
  language,
  languages,
  code,
  patchedCode,
  viewMode,
  onViewModeChange,
  onCodeChange,
  onFilenameChange,
  onLanguageChange,
  samples,
  onLoadSample,
  onUploadSingleFile,
  onUploadFolder,
  onUploadZip,
  onDropTransfer,
  hasProject,
  explorerOpen,
  onToggleExplorer,
  onScan,
  scanning,
  scan,
  findings,
  liveCheck,
  selectedFindingId,
  jumpLine,
  onSelectFindingByLine,
  onDownloadCorrected,
  llmProvider,
  useAi,
  onUseAiChange,
}: CodeEditorPaneProps) {
  const { theme } = useTheme();
  const editorRef = useRef<Monaco.editor.IStandaloneCodeEditor | null>(null);
  const monacoRef = useRef<typeof Monaco | null>(null);
  const decorationsRef = useRef<string[]>([]);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);
  const zipInputRef = useRef<HTMLInputElement | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const viewModeRef = useRef(viewMode);
  viewModeRef.current = viewMode;

  const [uploadMenuOpen, setUploadMenuOpen] = useState(false);
  const [draggingOver, setDraggingOver] = useState(false);

  const langList = languages.length > 0 ? languages : DEFAULT_LANGUAGE_OPTIONS;
  const activeLangSpec = langList.find((l) => l.id === language);
  const monacoLanguage = activeLangSpec?.monaco_id ?? (language === 'auto' ? 'plaintext' : language);

  useEffect(() => {
    const el = folderInputRef.current;
    if (el) {
      el.setAttribute('webkitdirectory', '');
      el.setAttribute('directory', '');
    }
  }, []);

  useEffect(() => {
    if (!uploadMenuOpen) return;
    const handleDocClick = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setUploadMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', handleDocClick);
    return () => document.removeEventListener('mousedown', handleDocClick);
  }, [uploadMenuOpen]);

  const handleMount: OnMount = (editor, monaco) => {
    editorRef.current = editor;
    monacoRef.current = monaco;

    monaco.editor.defineTheme('trustpatch-light', {
      base: 'vs',
      inherit: true,
      rules: [],
      colors: {
        'editor.background': '#FFFFFF',
        'editor.lineHighlightBackground': '#F7F7F5',
        'editorLineNumber.foreground': '#A1A1AA',
        'editorLineNumber.activeForeground': '#18181B',
        'editorGutter.background': '#FAFAFA',
      },
    });

    monaco.editor.defineTheme('trustpatch-dark', {
      base: 'vs-dark',
      inherit: true,
      rules: [],
      colors: {
        'editor.background': '#111113',
        'editor.lineHighlightBackground': '#1A1A1D',
        'editorLineNumber.foreground': '#52525B',
        'editorLineNumber.activeForeground': '#E4E4E7',
        'editorGutter.background': '#111113',
      },
    });

    monaco.editor.setTheme(theme === 'dark' ? 'trustpatch-dark' : 'trustpatch-light');

    editor.onMouseDown((e) => {
      const line = e.target.position?.lineNumber;
      if (line) {
        onSelectFindingByLine(line);
      }
    });
  };

  useEffect(() => {
    if (monacoRef.current) {
      monacoRef.current.editor.setTheme(theme === 'dark' ? 'trustpatch-dark' : 'trustpatch-light');
    }
  }, [theme]);

  useEffect(() => {
    const editor = editorRef.current;
    const monaco = monacoRef.current;
    if (!editor || !monaco) return;

    const model = editor.getModel();
    if (viewMode === 'patched') {
      decorationsRef.current = editor.deltaDecorations(decorationsRef.current, []);
      if (model) {
        monaco.editor.setModelMarkers(model, 'trustpatch-live', []);
      }
      return;
    }

    const activeScanFindings = findings.filter(
      (f) => f.status !== 'verified' && f.status !== 'false_positive'
    );

    const decorationSource =
      activeScanFindings.length > 0
        ? activeScanFindings.map((f) => ({
            line: f.line,
            endLine: f.end_line || f.line,
            severity: f.severity,
            label: `**${f.severity.toUpperCase()} (${f.rule_id} / ${f.cwe})**: ${f.title}`,
          }))
        : (liveCheck?.diagnostics ?? []).map((d) => ({
            line: d.line,
            endLine: d.end_line || d.line,
            severity: d.severity,
            label: `**${d.severity.toUpperCase()} (${d.rule_id})**: ${d.title}`,
          }));

    const nextDecorations: Monaco.editor.IModelDeltaDecoration[] = decorationSource.map((d) => ({
      range: new monaco.Range(d.line, 1, d.endLine, 1),
      options: {
        isWholeLine: true,
        className: `tp-line-${d.severity}`,
        glyphMarginClassName: `tp-gutter-${d.severity}`,
        hoverMessage: { value: d.label },
      },
    }));

    decorationsRef.current = editor.deltaDecorations(decorationsRef.current, nextDecorations);

    if (model) {
      const markers: Monaco.editor.IMarkerData[] = (liveCheck?.diagnostics ?? []).map((d) => ({
        startLineNumber: d.line,
        startColumn: 1,
        endLineNumber: d.end_line || d.line,
        endColumn: Math.max(2, model.getLineMaxColumn(Math.min(d.line, model.getLineCount()))),
        message: `[${d.rule_id}] ${d.title}`,
        severity:
          d.severity === 'critical' || d.severity === 'high'
            ? monaco.MarkerSeverity.Error
            : d.severity === 'medium'
              ? monaco.MarkerSeverity.Warning
              : monaco.MarkerSeverity.Info,
      }));
      monaco.editor.setModelMarkers(model, 'trustpatch-live', markers);
    }
  }, [findings, liveCheck, viewMode, selectedFindingId]);

  useEffect(() => {
    if (jumpLine && editorRef.current) {
      editorRef.current.revealLineInCenter(jumpLine);
      editorRef.current.setPosition({ lineNumber: jumpLine, column: 1 });
    }
  }, [jumpLine]);

  const handleLanguageSelect = (nextLang: string) => {
    onLanguageChange(nextLang);
    const spec = langList.find((l) => l.id === nextLang);
    if (spec) {
      const stem = filename.includes('.') ? filename.slice(0, filename.lastIndexOf('.')) : filename;
      onFilenameChange(`${stem || 'submission'}${spec.default_ext}`);
    }
  };

  const displayedCode = viewMode === 'patched' && patchedCode !== null ? patchedCode : code;
  const hasCorrectedCode = patchedCode !== null && patchedCode !== code;
  const stageLabel: Record<string, string> = {
    queued: 'Queued',
    validate: 'Validating',
    parse: 'Parsing AST',
    detect: 'Analysing',
    explain: 'Explaining',
    remediate: 'Preparing fixes',
    completed: 'Completed',
    failed: 'Failed',
  };

  const acceptExtensions = langList.flatMap((l) => l.extensions).join(',');

  return (
    <div
      className="relative flex h-full flex-col bg-tp-surface"
      onDragOver={(e) => {
        e.preventDefault();
        setDraggingOver(true);
      }}
      onDragLeave={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node)) {
          setDraggingOver(false);
        }
      }}
      onDrop={(e) => {
        e.preventDefault();
        setDraggingOver(false);
        if (e.dataTransfer) {
          onDropTransfer(e.dataTransfer);
        }
      }}
    >
      {draggingOver && (
        <div className="absolute inset-0 z-30 flex items-center justify-center bg-tp-surface/90 backdrop-blur-sm border-2 border-dashed border-tp-accent m-2 rounded-card pointer-events-none">
          <div className="text-center space-y-2">
            <Upload className="mx-auto h-8 w-8 text-tp-accent" aria-hidden="true" />
            <div className="font-display text-sm font-bold text-tp-ink">
              Drop a file, folder, or .zip archive
            </div>
            <p className="text-xs text-tp-muted">
              Build artifacts and private keys are automatically filtered out.
            </p>
          </div>
        </div>
      )}

      {/* Studio File & Action Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-tp-border bg-tp-surface px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          {hasProject && (
            <button
              type="button"
              onClick={onToggleExplorer}
              aria-label={explorerOpen ? 'Hide project explorer' : 'Show project explorer'}
              className={`inline-flex items-center gap-1.5 rounded-btn border px-2.5 py-1.5 text-xs font-medium transition ${
                explorerOpen
                  ? 'border-tp-ink bg-tp-surfaceAlt text-tp-ink'
                  : 'border-tp-border bg-tp-surface text-tp-muted hover:text-tp-ink'
              }`}
            >
              <FolderTree className="h-3.5 w-3.5" aria-hidden="true" />
              Files
            </button>
          )}

          <div className="flex items-center gap-1.5 rounded-btn border border-tp-border bg-tp-surfaceAlt/60 px-2.5 py-1 text-xs focus-within:border-tp-borderStrong">
            <FileCode2 className="h-3.5 w-3.5 text-tp-muted" aria-hidden="true" />
            <input
              aria-label="Filename"
              value={filename}
              onChange={(e) => onFilenameChange(e.target.value)}
              className="w-28 sm:w-32 bg-transparent font-mono text-xs font-medium text-tp-ink focus:outline-none"
            />
          </div>

          <select
            aria-label="Programming language"
            value={language}
            onChange={(e) => handleLanguageSelect(e.target.value)}
            className="rounded-btn border border-tp-border bg-tp-surface px-2.5 py-1.5 text-xs font-medium text-tp-ink focus:border-tp-borderStrong focus:outline-none"
          >
            <option value="auto">Auto-detect</option>
            {langList.map((l) => (
              <option key={l.id} value={l.id}>
                {l.label}
              </option>
            ))}
          </select>

          {/* Hidden Inputs for File, Folder, and ZIP */}
          <input
            ref={fileInputRef}
            type="file"
            accept={acceptExtensions}
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) onUploadSingleFile(file);
              e.target.value = '';
            }}
          />
          <input
            ref={folderInputRef}
            type="file"
            multiple
            className="hidden"
            onChange={(e) => {
              if (e.target.files && e.target.files.length > 0) {
                onUploadFolder(e.target.files);
              }
              e.target.value = '';
            }}
          />
          <input
            ref={zipInputRef}
            type="file"
            accept=".zip,application/zip"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) onUploadZip(file);
              e.target.value = '';
            }}
          />

          {/* Unified Upload Menu (File / Folder / ZIP) */}
          <div className="relative" ref={menuRef}>
            <button
              type="button"
              onClick={() => setUploadMenuOpen((v) => !v)}
              aria-expanded={uploadMenuOpen}
              aria-haspopup="menu"
              className="inline-flex items-center gap-1.5 rounded-btn border border-tp-border bg-tp-surface px-2.5 py-1.5 text-xs font-medium text-tp-ink hover:bg-tp-surfaceAlt transition"
            >
              <Upload className="h-3.5 w-3.5 text-tp-muted" aria-hidden="true" />
              Upload
              <ChevronDown className="h-3 w-3 text-tp-subtle" aria-hidden="true" />
            </button>

            {uploadMenuOpen && (
              <div
                role="menu"
                className="absolute right-0 sm:left-0 sm:right-auto mt-1.5 w-52 max-w-[calc(100vw-2rem)] rounded-card border border-tp-border bg-tp-surface p-1 shadow-elevated z-40"
              >
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setUploadMenuOpen(false);
                    fileInputRef.current?.click();
                  }}
                  className="flex w-full items-center gap-2.5 rounded-btn px-3 py-2 text-left text-xs text-tp-ink hover:bg-tp-surfaceAlt transition"
                >
                  <FileCode2 className="h-3.5 w-3.5 text-tp-muted shrink-0" aria-hidden="true" />
                  <div>
                    <div className="font-semibold">Single file</div>
                    <div className="text-[10px] text-tp-muted">Scan one source file</div>
                  </div>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setUploadMenuOpen(false);
                    folderInputRef.current?.click();
                  }}
                  className="flex w-full items-center gap-2.5 rounded-btn px-3 py-2 text-left text-xs text-tp-ink hover:bg-tp-surfaceAlt transition"
                >
                  <FolderOpen className="h-3.5 w-3.5 text-tp-accent shrink-0" aria-hidden="true" />
                  <div>
                    <div className="font-semibold">Project folder</div>
                    <div className="text-[10px] text-tp-muted">Select &amp; batch-scan files</div>
                  </div>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setUploadMenuOpen(false);
                    zipInputRef.current?.click();
                  }}
                  className="flex w-full items-center gap-2.5 rounded-btn px-3 py-2 text-left text-xs text-tp-ink hover:bg-tp-surfaceAlt transition"
                >
                  <FileArchive className="h-3.5 w-3.5 text-tp-accent shrink-0" aria-hidden="true" />
                  <div>
                    <div className="font-semibold">ZIP archive (.zip)</div>
                    <div className="text-[10px] text-tp-muted">Safe unpack &amp; file picker</div>
                  </div>
                </button>
              </div>
            )}
          </div>

          <select
            aria-label="Load sample code"
            defaultValue=""
            onChange={(e) => {
              if (e.target.value) {
                onLoadSample(e.target.value);
                e.target.value = '';
              }
            }}
            className="rounded-btn border border-tp-border bg-tp-surface px-2.5 py-1.5 text-xs font-medium text-tp-ink focus:border-tp-borderStrong focus:outline-none"
          >
            <option value="" disabled>
              Load sample ▾
            </option>
            {samples.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
              </option>
            ))}
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {llmProvider !== 'none' && (
            <label className="inline-flex items-center gap-1.5 rounded-btn border border-tp-border bg-tp-surfaceAlt/50 px-2.5 py-1 text-xs font-medium text-tp-ink cursor-pointer">
              <input
                type="checkbox"
                checked={useAi}
                onChange={(e) => onUseAiChange(e.target.checked)}
                className="accent-tp-accent rounded"
              />
              <Sparkles className="h-3 w-3 text-tp-accent" aria-hidden="true" />
              <span>AI Explain</span>
            </label>
          )}

          {hasCorrectedCode && (
            <button
              type="button"
              onClick={onDownloadCorrected}
              className="inline-flex items-center gap-1.5 rounded-btn border border-tp-accent/40 bg-tp-accent/10 px-3 py-1.5 text-xs font-semibold text-tp-accent hover:bg-tp-accent/15 transition"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Download Fixed
            </button>
          )}

          <button
            type="button"
            onClick={onScan}
            disabled={scanning || !code.trim()}
            className="inline-flex items-center gap-1.5 rounded-btn bg-tp-primary px-4 py-1.5 text-xs font-semibold text-tp-primaryInk hover:opacity-90 transition disabled:opacity-40"
          >
            <Play className="h-3.5 w-3.5 fill-current" aria-hidden="true" />
            {scanning ? 'Scanning…' : 'Scan Code'}
          </button>
        </div>
      </div>

      {/* Editor Sub-bar: Safety badge, Live Check, Original/Corrected switch */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-tp-border bg-tp-surfaceAlt/50 px-4 py-1.5 text-[11px]">
        <div className="flex flex-wrap items-center gap-3">
          <span className="inline-flex items-center gap-1.5 font-medium text-tp-accent">
            <Lock className="h-3 w-3" aria-hidden="true" />
            Code is analysed, never executed
          </span>

          {liveCheck && code.trim() && (
            <span
              className={`inline-flex items-center gap-1 font-medium ${
                liveCheck.error_count > 0
                  ? 'text-red-600 dark:text-red-400'
                  : 'text-tp-muted'
              }`}
            >
              {liveCheck.error_count > 0 ? (
                <AlertTriangle className="h-3 w-3" aria-hidden="true" />
              ) : (
                <CheckCircle2 className="h-3 w-3 text-tp-accent" aria-hidden="true" />
              )}
              Live check: {liveCheck.error_count} syntax error(s) · {liveCheck.security_count}{' '}
              pattern(s)
            </span>
          )}

          {llmProvider !== 'none' && useAi && (
            <span className="inline-flex items-center gap-1 text-tp-muted">
              <Shield className="h-3 w-3 text-tp-accent" aria-hidden="true" />
              Secrets masked before AI call
            </span>
          )}
        </div>

        <div className="flex items-center gap-2" aria-live="polite">
          {scan && (
            <span className="rounded-full border border-tp-border bg-tp-surface px-2.5 py-0.5 text-[11px] font-medium text-tp-muted">
              {stageLabel[scan.stage] ?? scan.status} ·{' '}
              <span className="font-mono text-tp-ink">{scan.language}</span>
            </span>
          )}

          {hasCorrectedCode && (
            <div className="inline-flex rounded-btn border border-tp-border bg-tp-surface p-0.5">
              <button
                type="button"
                onClick={() => {
                  viewModeRef.current = 'original';
                  onViewModeChange('original');
                }}
                className={`rounded-[5px] px-2.5 py-0.5 text-[11px] font-medium transition ${
                  viewMode === 'original'
                    ? 'bg-tp-primary text-tp-primaryInk'
                    : 'text-tp-muted hover:text-tp-ink'
                }`}
              >
                Original
              </button>
              <button
                type="button"
                onClick={() => {
                  viewModeRef.current = 'patched';
                  onViewModeChange('patched');
                }}
                className={`rounded-[5px] px-2.5 py-0.5 text-[11px] font-semibold transition ${
                  viewMode === 'patched'
                    ? 'bg-tp-accent text-tp-accentInk'
                    : 'text-tp-muted hover:text-tp-ink'
                }`}
              >
                Corrected copy
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Monaco Editor Canvas */}
      <div className="relative flex-1 min-h-[460px]">
        <Editor
          height="100%"
          language={monacoLanguage}
          theme={theme === 'dark' ? 'trustpatch-dark' : 'trustpatch-light'}
          value={displayedCode}
          onChange={(val) => {
            const next = val ?? '';
            if (viewModeRef.current === 'original' && next !== code) {
              onCodeChange(next);
            }
          }}
          onMount={handleMount}
          options={{
            minimap: { enabled: false },
            fontSize: 13,
            lineHeight: 21,
            padding: { top: 12, bottom: 12 },
            fontFamily: '"JetBrains Mono", ui-monospace, monospace',
            glyphMargin: true,
            lineNumbers: 'on',
            readOnly: viewMode === 'patched',
            scrollBeyondLastLine: false,
            automaticLayout: true,
            wordWrap: 'on',
            renderLineHighlight: 'gutter',
          }}
        />
      </div>
    </div>
  );
}
