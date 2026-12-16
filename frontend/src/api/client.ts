import type {
  ApproveAllResponse,
  AuditEvent,
  AuthProvidersResponse,
  BatchScanFileInput,
  BatchScanResponse,
  Finding,
  Fix,
  ForgotPasswordResponse,
  HealthResponse,
  LanguageOption,
  LiveCheckResponse,
  SampleCode,
  SampleInfo,
  Scan,
  ScanListItem,
  User,
  Verification,
} from '../types/api';

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const RETRYABLE_GATEWAY_STATUSES = new Set([502, 503, 504]);

function delayMs(ms: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? 'GET').toUpperCase();
  const headers = new Headers(init.headers);

  if (!headers.has('Content-Type') && init.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    headers.set('X-Requested-With', 'TrustPatch');
  }

  const maxAttempts = method === 'GET' ? 3 : 1;
  let res: Response | null = null;
  let lastNetErr: unknown = null;

  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      res = await fetch(path, {
        ...init,
        method,
        headers,
        credentials: 'include',
      });
      if (!RETRYABLE_GATEWAY_STATUSES.has(res.status) || attempt === maxAttempts) {
        break;
      }
    } catch (err) {
      if (init.signal?.aborted) {
        throw err;
      }
      lastNetErr = err;
      if (attempt === maxAttempts) {
        throw err;
      }
    }
    await delayMs(900 * attempt);
  }

  if (!res) {
    throw lastNetErr instanceof Error ? lastNetErr : new Error('Network request failed');
  }

  if (res.status === 204) {
    return undefined as T;
  }

  const text = await res.text();
  let json: Record<string, unknown> | null = null;
  try {
    json = text ? (JSON.parse(text) as Record<string, unknown>) : null;
  } catch {
    json = null;
  }

  if (!res.ok) {
    const errObj = json?.error as { code?: string; message?: string } | undefined;
    throw new ApiError(
      res.status,
      errObj?.code ?? 'HTTP_ERROR',
      errObj?.message ?? `Request failed (${res.status})`
    );
  }

  return json as T;
}

export const api = {
  health: () => request<HealthResponse>('/api/health'),

  register: (email: string, password: string) =>
    request<User>('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),

  login: (email: string, password: string) =>
    request<User>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),

  demoLogin: () =>
    request<User>('/api/auth/demo', {
      method: 'POST',
    }),

  logout: () =>
    request<void>('/api/auth/logout', {
      method: 'POST',
    }),

  me: () => request<User>('/api/auth/me'),

  authProviders: () => request<AuthProvidersResponse>('/api/auth/providers'),

  forgotPassword: (email: string) =>
    request<ForgotPasswordResponse>('/api/auth/forgot-password', {
      method: 'POST',
      body: JSON.stringify({ email }),
    }),

  resetPassword: (token: string, newPassword: string) =>
    request<{ message: string }>('/api/auth/reset-password', {
      method: 'POST',
      body: JSON.stringify({ token, new_password: newPassword }),
    }),

  listLanguages: () => request<LanguageOption[]>('/api/languages'),
  listSamples: () => request<SampleInfo[]>('/api/samples'),
  getSample: (id: string) => request<SampleCode>(`/api/samples/${encodeURIComponent(id)}`),

  createScan: (filename: string, language: string, code: string, useAi: boolean) =>
    request<{ id: string; status: string }>('/api/scans', {
      method: 'POST',
      body: JSON.stringify({
        filename,
        language,
        code,
        options: { use_ai: useAi },
      }),
    }),

  createBatchScan: (files: BatchScanFileInput[], useAi: boolean) =>
    request<BatchScanResponse>('/api/scans/batch', {
      method: 'POST',
      body: JSON.stringify({
        files,
        options: { use_ai: useAi },
      }),
    }),

  liveCheck: (filename: string, language: string, code: string, signal?: AbortSignal) =>
    request<LiveCheckResponse>('/api/scans/check', {
      method: 'POST',
      signal,
      body: JSON.stringify({
        filename,
        language,
        code,
        options: { use_ai: false },
      }),
    }),

  listScans: (limit = 20, offset = 0) =>
    request<ScanListItem[]>(`/api/scans?limit=${limit}&offset=${offset}`),

  getScan: (scanId: string) => request<Scan>(`/api/scans/${encodeURIComponent(scanId)}`),

  getScanCode: (scanId: string) =>
    request<{ code: string }>(`/api/scans/${encodeURIComponent(scanId)}/code`),

  getScanPatched: (scanId: string) =>
    request<{ code: string }>(`/api/scans/${encodeURIComponent(scanId)}/patched`),

  deleteScan: (scanId: string) =>
    request<void>(`/api/scans/${encodeURIComponent(scanId)}`, { method: 'DELETE' }),

  listFindings: (scanId: string, severity = '', status = '') => {
    const params = new URLSearchParams();
    if (severity) params.set('severity', severity);
    if (status) params.set('status', status);
    const qs = params.toString();
    return request<Finding[]>(
      `/api/scans/${encodeURIComponent(scanId)}/findings${qs ? `?${qs}` : ''}`
    );
  },

  explainFinding: (findingId: string) =>
    request<Finding>(`/api/findings/${encodeURIComponent(findingId)}/explain`, {
      method: 'POST',
    }),

  markFalsePositive: (findingId: string) =>
    request<Finding>(`/api/findings/${encodeURIComponent(findingId)}/false-positive`, {
      method: 'POST',
    }),

  regenerateFix: (findingId: string) =>
    request<Fix>(`/api/findings/${encodeURIComponent(findingId)}/fix/regenerate`, {
      method: 'POST',
    }),

  approveFix: (findingId: string, customDiff?: string) =>
    request<Verification>(`/api/findings/${encodeURIComponent(findingId)}/fix/approve`, {
      method: 'POST',
      body: customDiff !== undefined ? JSON.stringify({ diff: customDiff }) : undefined,
    }),

  rejectFix: (findingId: string) =>
    request<void>(`/api/findings/${encodeURIComponent(findingId)}/fix/reject`, {
      method: 'POST',
    }),

  approveAllFixes: (scanId: string) =>
    request<ApproveAllResponse>(`/api/scans/${encodeURIComponent(scanId)}/fix/approve-all`, {
      method: 'POST',
    }),

  createReport: (scanId: string, format: 'html' | 'pdf' | 'json') =>
    request<{ id: string; format: string; download_url: string }>(
      `/api/scans/${encodeURIComponent(scanId)}/reports`,
      {
        method: 'POST',
        body: JSON.stringify({ format }),
      }
    ),

  listAudit: (limit = 50) => request<AuditEvent[]>(`/api/audit?limit=${limit}`),
};
