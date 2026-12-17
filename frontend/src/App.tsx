import { Suspense, lazy, useEffect, useState } from 'react';
import { QueryClient, QueryClientProvider, useQuery, useQueryClient } from '@tanstack/react-query';
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { ApiError, api } from './api/client';
import { AppHeader } from './components/AppHeader';
import { BrandMark } from './components/BrandMark';
import { SiteEntrance } from './components/SiteEntrance';
import { ThemeProvider } from './context/ThemeContext';
import { AuthPage } from './pages/AuthPage';
import type { User } from './types/api';
import {
  readCachedUser,
  readOAuthPending,
  writeCachedUser,
  writeOAuthPending,
} from './utils/sessionHint';

const WorkspacePage = lazy(() =>
  import('./pages/WorkspacePage').then((m) => ({ default: m.WorkspacePage }))
);
const HistoryPage = lazy(() =>
  import('./pages/HistoryPage').then((m) => ({ default: m.HistoryPage }))
);
const ResetPasswordPage = lazy(() =>
  import('./pages/ResetPasswordPage').then((m) => ({ default: m.ResetPasswordPage }))
);

function createAppQueryClient() {
  return new QueryClient({
    defaultOptions: {
      queries: {
        retry: false,
        refetchOnWindowFocus: false,
        staleTime: 60_000,
      },
    },
  });
}

function StudioLoader({ subtitle }: { subtitle?: string }) {
  return (
    <div className="min-h-screen bg-tp-bg text-tp-muted flex flex-col items-center justify-center px-6 text-center gap-3">
      <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-tp-border bg-tp-surface shadow-card">
        <BrandMark className="h-6 w-6 animate-pulse" />
      </div>
      <div className="text-sm font-medium text-tp-ink">Opening TrustPatch Studio…</div>
      {subtitle && <div className="text-xs text-tp-muted max-w-sm">{subtitle}</div>}
    </div>
  );
}

export function Shell() {
  const location = useLocation();
  const queryClient = useQueryClient();
  const hasAuthError = new URLSearchParams(location.search).has('auth_error');

  const [cachedUser, setCachedUser] = useState<User | null>(() => readCachedUser());
  const [oauthPending, setOauthPending] = useState<boolean>(
    () => readOAuthPending() && !hasAuthError
  );
  const [manualUser, setManualUser] = useState<User | null>(null);
  const [loggedOut, setLoggedOut] = useState(false);
  const [loadDemoSample, setLoadDemoSample] = useState(false);

  const meQuery = useQuery({
    queryKey: ['auth-me'],
    queryFn: () => api.me(),
    enabled: !loggedOut,
  });

  useEffect(() => {
    if (meQuery.isSuccess) {
      writeCachedUser(meQuery.data);
      setCachedUser(meQuery.data);
      writeOAuthPending(false);
      setOauthPending(false);
    }
  }, [meQuery.isSuccess, meQuery.data]);

  useEffect(() => {
    if (!meQuery.isError) return;
    writeOAuthPending(false);
    setOauthPending(false);
    const err = meQuery.error;
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
      writeCachedUser(null);
      setCachedUser(null);
    }
  }, [meQuery.isError, meQuery.error]);

  const user = loggedOut ? null : (manualUser ?? meQuery.data ?? cachedUser ?? null);

  const healthQuery = useQuery({
    queryKey: ['health'],
    queryFn: () => api.health(),
    enabled: Boolean(user) || !meQuery.isLoading,
  });

  const handleLogout = async () => {
    try {
      await api.logout();
    } finally {
      writeCachedUser(null);
      writeOAuthPending(false);
      setCachedUser(null);
      setOauthPending(false);
      setManualUser(null);
      setLoggedOut(true);
      queryClient.clear();
    }
  };

  if (location.pathname === '/reset-password') {
    return (
      <Suspense fallback={<StudioLoader />}>
        <ResetPasswordPage />
      </Suspense>
    );
  }

  // Only pause briefly when returning directly from Google OAuth (server is already warm).
  if (oauthPending && meQuery.isLoading && !manualUser && !loggedOut) {
    return <StudioLoader subtitle="Completing Google sign-in…" />;
  }

  if (!user) {
    const scanNotice = location.pathname.startsWith('/scans/')
      ? 'Sign in or click Launch Demo to view this saved scan.'
      : undefined;
    return (
      <AuthPage
        notice={scanNotice}
        serverWarming={meQuery.isLoading}
        onAuthenticated={(u, demoFlag) => {
          writeCachedUser(u);
          writeOAuthPending(false);
          setCachedUser(u);
          setOauthPending(false);
          setLoggedOut(false);
          setManualUser(u);
          setLoadDemoSample(Boolean(demoFlag) && location.pathname === '/');
          queryClient.setQueryData(['auth-me'], u);
        }}
      />
    );
  }

  const llmProvider = healthQuery.data?.llm_provider ?? 'none';

  return (
    <div className="min-h-screen overflow-x-hidden bg-tp-bg text-tp-ink flex flex-col">
      <AppHeader
        user={user}
        health={healthQuery.data}
        syncingSession={meQuery.isLoading}
        onLogout={handleLogout}
      />
      <main className="flex-1 flex flex-col">
        <Suspense fallback={<StudioLoader />}>
          <Routes>
            <Route
              path="/"
              element={
                <WorkspacePage
                  llmProvider={llmProvider}
                  initialDemoSample={loadDemoSample}
                  onConsumedDemoSample={() => setLoadDemoSample(false)}
                />
              }
            />
            <Route path="/scans/:scanId" element={<WorkspacePage llmProvider={llmProvider} />} />
            <Route path="/history" element={<HistoryPage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Suspense>
      </main>
    </div>
  );
}

export function App() {
  const [queryClient] = useState(createAppQueryClient);

  return (
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <SiteEntrance />
          <Shell />
        </BrowserRouter>
      </QueryClientProvider>
    </ThemeProvider>
  );
}

export default App;
