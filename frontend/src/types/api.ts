export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Confidence = 'high' | 'medium' | 'low';
export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed';
export type FindingStatus =
  | 'detected'
  | 'explained'
  | 'fix_proposed'
  | 'approved'
  | 'verified'
  | 'still_open'
  | 'false_positive';
export type FixStatus = 'proposed' | 'approved' | 'rejected' | 'applied' | 'failed_verification';
export type Verdict = 'resolved' | 'still_open' | 'new_issue_introduced' | 'patch_rejected';
export type Source = 'ai' | 'template';

export interface User {
  id: string;
  email: string;
}

export interface AuthProvidersResponse {
  google_enabled: boolean;
  email_delivery_mode: 'resend' | 'brevo' | 'smtp' | 'dev';
}

export interface ForgotPasswordResponse {
  message: string;
  dev_reset_url: string | null;
}

export interface HealthResponse {
  status: string;
  version: string;
  analyzers: Record<string, string>;
  llm_provider: string;
}

export interface ScanSummary {
  total: number;
  by_severity: Record<Severity, number>;
  resolved: number;
  open: number;
}

export interface AnalyzerRun {
  name: string;
  version: string;
  ok: boolean;
  findings: number;
  ms: number;
}

export interface Scan {
  id: string;
  status: ScanStatus;
  stage: string;
  filename: string;
  language: string;
  code_sha256: string;
  patched_sha256: string | null;
  created_at: string;
  summary: ScanSummary;
  analyzers: AnalyzerRun[];
  warnings: string[];
  ai_explained_count: number;
  ai_total_count: number;
}

export interface ScanListItem {
  id: string;
  status: ScanStatus;
  filename: string;
  language: string;
  created_at: string;
  summary: ScanSummary;
}

export interface Explanation {
  what: string;
  why_it_matters: string;
  how_exploited: string;
  how_to_fix: string;
  source: Source;
}

export interface Impact {
  who_is_affected: string[];
  level: string;
  story: string;
}

export interface Fix {
  id: string;
  diff: string;
  reasoning: string[];
  source: Source;
  status: FixStatus;
}

export interface NewFinding {
  rule_id: string;
  line: number;
  severity: Severity;
  title: string;
}

export interface Verification {
  finding_id: string;
  verdict: Verdict;
  resolved: { finding_id: string }[];
  still_open: { finding_id: string }[];
  new_findings: NewFinding[];
  patch_checks: {
    applies_cleanly: boolean;
    parses: boolean;
    changed_line_ratio: number;
  };
  code_sha256_before: string;
  code_sha256_after: string;
  analyzers: AnalyzerRun[];
}

export interface Finding {
  id: string;
  scan_id: string;
  rule_id: string;
  source_tool: string;
  cwe: string;
  owasp: string;
  severity: Severity;
  confidence: Confidence;
  file: string;
  line: number;
  end_line: number;
  snippet: string;
  language: string;
  status: FindingStatus;
  title: string;
  needs_review: boolean;
  explanation: Explanation | null;
  impact: Impact | null;
  fix: Fix | null;
  verification: Verification | null;
}

export interface SampleInfo {
  id: string;
  name: string;
  language: string;
}

export interface SampleCode extends SampleInfo {
  code: string;
}

export interface LanguageOption {
  id: string;
  label: string;
  default_ext: string;
  extensions: string[];
  monaco_id: string;
}

export interface LiveDiagnostic {
  line: number;
  end_line: number;
  severity: Severity;
  rule_id: string;
  cwe: string;
  title: string;
  category: string;
}

export interface LiveCheckResponse {
  language: string;
  error_count: number;
  security_count: number;
  diagnostics: LiveDiagnostic[];
}

export interface AuditEvent {
  id: string;
  event: string;
  detail: Record<string, unknown>;
  created_at: string;
}

export interface ApproveAllResponse {
  applied_count: number;
  resolved_count: number;
  failed_count: number;
  results: Verification[];
}

export interface BatchScanFileInput {
  filename: string;
  language: string;
  code: string;
}

export interface BatchScanCreatedItem {
  index: number;
  id: string;
  filename: string;
  status: ScanStatus;
}

export interface BatchScanResponse {
  created: BatchScanCreatedItem[];
}
