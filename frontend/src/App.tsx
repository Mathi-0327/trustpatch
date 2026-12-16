import { useEffect, useState } from 'react';
import { QueryClient, QueryClientProvider, useQuery } from '@tanstack/react-query';
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { api } from './api/client';
import { AppHeader } from './components/AppHeader';
import { ThemeProvider } from './context/ThemeContext';
import { AuthPage } from './pages/AuthPage';
import { HistoryPage } from './pages/HistoryPage';
import { ResetPasswordPage } from './pages/ResetPasswordPage';
import { WorkspacePage } from './pages/WorkspacePage';
import type { User } from './types/api';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: false,
      refetchOnWindowFocus: false,
    },
  },
});

function Shell() {
  const location = useLocation();
  const [manualUser, setManualUser] = useState<User | null>(null);
  const [loggedOut, setLoggedOut] = useState(false);
  const [loadDemoSample, setLoadDemoSample] = useState(false);
  const [slowBoot, setSlowBoot] = useState(false);

  const meQuery = useQuery({
    queryKey: ['auth-me'],
    queryFn: () => api.me(),
    enabled: !loggedOut,
  });

  const healthQuery = useQuery({
    queryKey: ['health'],
    queryFn: () => api.health(),
  });

  useEffect(() => {
    if (!meQuery.isLoading) {
      setSlowBoot(false);
      return;
    }
    const timer = window.setTimeout(() => setSlowBoot(true), 2500);
    return () => window.clearTimeout(timer);
  }, [meQuery.isLoading]);

  const user = loggedOut ? null : (manualUser ?? meQuery.data ?? null);

  const handleLogout = async () => {
    await api.logout();
    setManualUser(null);
    setLoggedOut(true);
    queryClient.clear();
  };

  if (location.pathname === '/reset-password') {
    return <ResetPasswordPage />;
  }

  if (meQuery.isLoading && !manualUser && !loggedOut) {
    return (
      <div className="min-h-screen bg-tp-bg text-tp-muted flex flex-col items-center justify-center px-6 text-center gap-2">
        <div className="text-sm font-medium text-tp-ink">Loading TrustPatch Studio…</div>
        {slowBoot && (
          <div className="text-xs text-tp-muted max-w-sm">
            Waking up the analysis server after inactivity (first load can take 15–30s on free hosting).
          </div>
        )}
      </div>
    );
  }

  if (!user) {
    const scanNotice = location.pathname.startsWith('/scans/')
      ? 'Sign in or click Launch Demo to view this saved scan.'
      : undefined;
    return (
      <AuthPage
        notice={scanNotice}
        onAuthenticated={(u, demoFlag) => {
          setLoggedOut(false);
          setManualUser(u);
          setLoadDemoSample(Boolean(demoFlag) && location.pathname === '/');
          void queryClient.invalidateQueries({ queryKey: ['auth-me'] });
        }}
      />
    );
  }

  const llmProvider = healthQuery.data?.llm_provider ?? 'none';

  return (
    <div className="min-h-screen overflow-x-hidden bg-tp-bg text-tp-ink flex flex-col">
      <AppHeader user={user} health={healthQuery.data} onLogout={handleLogout} />
      <main className="flex-1 flex flex-col">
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
      </main>
    </div>
  );
}

export function App() {
  return (
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <Shell />
        </BrowserRouter>
      </QueryClientProvider>
    </ThemeProvider>
  );
}

export default App;
