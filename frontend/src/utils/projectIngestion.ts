import JSZip from 'jszip';
import type { LanguageOption, ScanStatus } from '../types/api';

export interface ProjectFileItem {
  id: string;
  name: string;
  relativePath: string;
  language: string;
  code: string;
  patchedCode: string | null;
  sizeBytes: number;
  selected: boolean;
  scanId: string | null;
  scanStatus: ScanStatus | null;
  totalFindings: number | null;
  resolvedFindings: number | null;
  error: string | null;
}

export interface SkippedFileInfo {
  path: string;
  reason: string;
}

export interface IngestionResult {
  projectName: string;
  sourceType: 'file' | 'folder' | 'zip';
  files: ProjectFileItem[];
  skipped: SkippedFileInfo[];
}

const MAX_FILES = 200;
const MAX_FILE_BYTES = 180_000;
const MAX_TOTAL_BYTES = 5_000_000;

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  '.venv',
  'venv',
  'env',
  'dist',
  'build',
  '.next',
  '.nuxt',
  'coverage',
  'target',
  '__pycache__',
  '.pytest_cache',
  '.mypy_cache',
  '.ruff_cache',
  '.idea',
  '.vscode',
  '__macosx',
]);

const BINARY_EXTS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.bmp',
  '.pdf',
  '.zip',
  '.tar',
  '.gz',
  '.tgz',
  '.7z',
  '.rar',
  '.exe',
  '.dll',
  '.so',
  '.dylib',
  '.woff',
  '.woff2',
  '.ttf',
  '.eot',
  '.mp3',
  '.mp4',
  '.wav',
  '.avi',
  '.pyc',
  '.pyo',
  '.class',
  '.jar',
  '.o',
  '.a',
  '.db',
  '.sqlite',
  '.sqlite3',
]);

const SENSITIVE_EXTS = new Set(['.pem', '.key', '.p12', '.pfx', '.crt']);

const CODE_EXTENSIONS = new Set([
  '.py',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.java',
  '.go',
  '.c',
  '.h',
  '.cpp',
  '.cc',
  '.hpp',
  '.cs',
  '.php',
  '.rb',
  '.rs',
  '.sql',
  '.sh',
  '.bash',
  '.yml',
  '.yaml',
  '.txt',
]);

function getExtension(filename: string): string {
  const idx = filename.lastIndexOf('.');
  return idx >= 0 ? filename.slice(idx).toLowerCase() : '';
}

const FALLBACK_EXT_LANG: Record<string, string> = {
  '.py': 'python',
  '.js': 'javascript',
  '.jsx': 'javascript',
  '.mjs': 'javascript',
  '.cjs': 'javascript',
  '.ts': 'typescript',
  '.tsx': 'typescript',
  '.java': 'java',
  '.go': 'go',
  '.c': 'c',
  '.h': 'c',
  '.cpp': 'cpp',
  '.cc': 'cpp',
  '.hpp': 'cpp',
  '.cs': 'csharp',
  '.php': 'php',
  '.rb': 'ruby',
  '.rs': 'rust',
  '.sql': 'sql',
  '.sh': 'shell',
  '.bash': 'shell',
  '.yml': 'yaml',
  '.yaml': 'yaml',
};

export function detectLanguageFromFilename(
  filename: string,
  languages: LanguageOption[]
): string {
  const lower = filename.toLowerCase();
  const matched = languages.find((l) => l.extensions.some((ext) => lower.endsWith(ext)));
  if (matched) return matched.id;
  const ext = getExtension(lower);
  return FALLBACK_EXT_LANG[ext] ?? 'auto';
}

export function classifySkipReason(relativePath: string, sizeBytes?: number): string | null {
  const norm = relativePath.replace(/\\/g, '/').replace(/^\/+/, '');
  if (!norm || norm.includes('..')) {
    return 'Invalid or unsafe path';
  }
  const segments = norm.split('/').filter(Boolean);
  for (let i = 0; i < segments.length - 1; i += 1) {
    if (IGNORED_DIRS.has(segments[i].toLowerCase())) {
      return 'Ignored build/dependency directory';
    }
  }
  const base = segments[segments.length - 1] ?? '';
  const lowerBase = base.toLowerCase();

  if (
    (lowerBase === '.env' || lowerBase.startsWith('.env.')) &&
    lowerBase !== '.env.example' &&
    lowerBase !== '.env.sample'
  ) {
    return 'Sensitive .env file skipped for safety';
  }
  const ext = getExtension(lowerBase);
  if (SENSITIVE_EXTS.has(ext) || lowerBase === 'id_rsa' || lowerBase === 'id_ed25519') {
    return 'Private key/certificate file skipped for safety';
  }
  if (BINARY_EXTS.has(ext)) {
    return 'Binary file skipped';
  }
  if (sizeBytes !== undefined && sizeBytes > MAX_FILE_BYTES) {
    return `Exceeds ${Math.round(MAX_FILE_BYTES / 1000)} KB per-file limit`;
  }
  const isAllowedConfigExample = lowerBase === '.env.example' || lowerBase === '.env.sample';
  if (!isAllowedConfigExample && !CODE_EXTENSIONS.has(ext)) {
    return 'Unsupported file type';
  }
  return null;
}

function readFileAsText(file: File): Promise<string> {
  if (typeof file.text === 'function') {
    return file.text();
  }
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result : '');
    reader.onerror = () => reject(reader.error ?? new Error('Failed to read file'));
    reader.readAsText(file);
  });
}

function readFileAsArrayBuffer(file: File): Promise<ArrayBuffer> {
  if (typeof file.arrayBuffer === 'function') {
    return file.arrayBuffer();
  }
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (reader.result instanceof ArrayBuffer) {
        resolve(reader.result);
      } else {
        reject(new Error('Failed to read binary buffer'));
      }
    };
    reader.onerror = () => reject(reader.error ?? new Error('Failed to read file'));
    reader.readAsArrayBuffer(file);
  });
}

function isLikelyText(content: string): boolean {
  return !content.includes('\u0000');
}

function createProjectItem(
  relativePath: string,
  code: string,
  languages: LanguageOption[]
): ProjectFileItem {
  const cleanPath = relativePath.replace(/\\/g, '/').replace(/^\/+/, '');
  const parts = cleanPath.split('/');
  const name = parts[parts.length - 1] || 'submission.py';
  return {
    id: `${cleanPath}::${Math.random().toString(36).slice(2, 8)}`,
    name,
    relativePath: cleanPath,
    language: detectLanguageFromFilename(name, languages),
    code,
    patchedCode: null,
    sizeBytes: new TextEncoder().encode(code).length,
    selected: true,
    scanId: null,
    scanStatus: null,
    totalFindings: null,
    resolvedFindings: null,
    error: null,
  };
}

export async function ingestSingleFile(
  file: File,
  languages: LanguageOption[]
): Promise<IngestionResult> {
  if (file.name.toLowerCase().endsWith('.zip')) {
    return ingestZipFile(file, languages);
  }
  if (file.size > MAX_FILE_BYTES) {
    throw new Error(
      `"${file.name}" is too large (${Math.round(file.size / 1024)} KB). Max per file is ${Math.round(MAX_FILE_BYTES / 1000)} KB.`
    );
  }
  const text = await readFileAsText(file);
  if (!isLikelyText(text)) {
    throw new Error(`"${file.name}" appears to be a binary file and cannot be scanned.`);
  }
  return {
    projectName: file.name,
    sourceType: 'file',
    files: [createProjectItem(file.name, text, languages)],
    skipped: [],
  };
}

export async function ingestFileList(
  fileList: FileList | File[],
  languages: LanguageOption[],
  fallbackName = 'Uploaded Folder'
): Promise<IngestionResult> {
  const arr = Array.from(fileList);
  if (arr.length === 1 && arr[0].name.toLowerCase().endsWith('.zip')) {
    return ingestZipFile(arr[0], languages);
  }

  const firstRel = (arr[0] as File & { webkitRelativePath?: string }).webkitRelativePath || '';
  const rootFolder = firstRel.includes('/') ? firstRel.split('/')[0] : fallbackName;

  const files: ProjectFileItem[] = [];
  const skipped: SkippedFileInfo[] = [];
  let totalBytes = 0;

  for (const file of arr) {
    const rel =
      (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
    const reason = classifySkipReason(rel, file.size);
    if (reason) {
      skipped.push({ path: rel, reason });
      continue;
    }
    if (files.length >= MAX_FILES) {
      skipped.push({ path: rel, reason: `Max ${MAX_FILES} source files reached` });
      continue;
    }
    const text = await readFileAsText(file);
    if (!isLikelyText(text)) {
      skipped.push({ path: rel, reason: 'Binary content detected' });
      continue;
    }
    const byteLen = new TextEncoder().encode(text).length;
    if (totalBytes + byteLen > MAX_TOTAL_BYTES) {
      skipped.push({ path: rel, reason: 'Project 5 MB extracted text cap reached' });
      continue;
    }
    totalBytes += byteLen;
    files.push(createProjectItem(rel, text, languages));
  }

  files.sort((a, b) => a.relativePath.localeCompare(b.relativePath));
  return {
    projectName: rootFolder,
    sourceType: 'folder',
    files,
    skipped,
  };
}

export async function ingestZipFile(
  zipFile: File,
  languages: LanguageOption[]
): Promise<IngestionResult> {
  const buffer = await readFileAsArrayBuffer(zipFile);
  const zip = await JSZip.loadAsync(buffer);

  const files: ProjectFileItem[] = [];
  const skipped: SkippedFileInfo[] = [];
  let totalBytes = 0;

  const entries = Object.values(zip.files).filter((e) => !e.dir);
  for (const entry of entries) {
    const rel = entry.name.replace(/\\/g, '/').replace(/^\/+/, '');
    const reason = classifySkipReason(rel);
    if (reason) {
      skipped.push({ path: rel, reason });
      continue;
    }
    if (files.length >= MAX_FILES) {
      skipped.push({ path: rel, reason: `Max ${MAX_FILES} source files reached` });
      continue;
    }
    const bytes = await entry.async('uint8array');
    if (bytes.byteLength > MAX_FILE_BYTES) {
      skipped.push({
        path: rel,
        reason: `Exceeds ${Math.round(MAX_FILE_BYTES / 1000)} KB per-file limit`,
      });
      continue;
    }
    if (totalBytes + bytes.byteLength > MAX_TOTAL_BYTES) {
      skipped.push({ path: rel, reason: 'Archive 5 MB extracted text cap reached' });
      continue;
    }
    const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    if (!isLikelyText(text)) {
      skipped.push({ path: rel, reason: 'Binary content detected' });
      continue;
    }
    totalBytes += bytes.byteLength;
    files.push(createProjectItem(rel, text, languages));
  }

  files.sort((a, b) => a.relativePath.localeCompare(b.relativePath));
  return {
    projectName: zipFile.name.replace(/\.zip$/i, '') || 'archive',
    sourceType: 'zip',
    files,
    skipped,
  };
}

// Helper for drag-and-drop directories via FileSystemEntry API
interface EntryLike {
  isFile: boolean;
  isDirectory: boolean;
  name: string;
  fullPath: string;
  file?: (cb: (f: File) => void, err?: (e: unknown) => void) => void;
  createReader?: () => {
    readEntries: (cb: (entries: EntryLike[]) => void, err?: (e: unknown) => void) => void;
  };
}

async function readEntryFiles(entry: EntryLike, prefix = ''): Promise<File[]> {
  if (entry.isFile && entry.file) {
    const file = await new Promise<File>((resolve, reject) => {
      entry.file!(resolve, reject);
    });
    const relPath = prefix ? `${prefix}/${file.name}` : file.name;
    Object.defineProperty(file, 'webkitRelativePath', {
      value: relPath,
      configurable: true,
    });
    return [file];
  }

  if (entry.isDirectory && entry.createReader) {
    if (IGNORED_DIRS.has(entry.name.toLowerCase())) {
      return [];
    }
    const reader = entry.createReader();
    const collected: EntryLike[] = [];
    while (true) {
      const batch = await new Promise<EntryLike[]>((resolve, reject) => {
        reader.readEntries(resolve, reject);
      });
      if (batch.length === 0) break;
      collected.push(...batch);
    }
    const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
    const nested = await Promise.all(collected.map((c) => readEntryFiles(c, nextPrefix)));
    return nested.flat();
  }

  return [];
}

export async function ingestDataTransfer(
  dataTransfer: DataTransfer,
  languages: LanguageOption[]
): Promise<IngestionResult | null> {
  const items = Array.from(dataTransfer.items ?? []);
  const entries: EntryLike[] = [];
  for (const item of items) {
    const getter = (item as unknown as { webkitGetAsEntry?: () => EntryLike | null })
      .webkitGetAsEntry;
    if (typeof getter === 'function') {
      const entry = getter.call(item);
      if (entry) entries.push(entry);
    }
  }

  if (entries.length > 0) {
    const hasDir = entries.some((e) => e.isDirectory);
    if (!hasDir && entries.length === 1 && dataTransfer.files.length === 1) {
      return ingestSingleFile(dataTransfer.files[0], languages);
    }
    const collected = (await Promise.all(entries.map((e) => readEntryFiles(e)))).flat();
    return ingestFileList(collected, languages, entries[0]?.name || 'Dropped Folder');
  }

  if (dataTransfer.files.length === 1) {
    return ingestSingleFile(dataTransfer.files[0], languages);
  }
  if (dataTransfer.files.length > 1) {
    return ingestFileList(dataTransfer.files, languages, 'Dropped Files');
  }
  return null;
}

export async function exportProjectAsZip(
  files: ProjectFileItem[],
  projectName: string
): Promise<void> {
  const zip = new JSZip();
  for (const f of files) {
    zip.file(f.relativePath, f.patchedCode ?? f.code);
  }
  const blob = await zip.generateAsync({ type: 'blob' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  const safeName = (projectName || 'project').replace(/[^A-Za-z0-9._-]/g, '_');
  a.href = url;
  a.download = `fixed_${safeName}.zip`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
