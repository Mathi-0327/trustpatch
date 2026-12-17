import { useState } from 'react';
import { Activity, History, LogOut, Moon, Sun, Terminal } from 'lucide-react';
import { Link, useLocation } from 'react-router-dom';
import { useTheme } from '../context/ThemeContext';
import type { HealthResponse, User } from '../types/api';
import { BrandMark } from './BrandMark';

interface AppHeaderProps {
  user: User;
  health: HealthResponse | undefined;
  syncingSession?: boolean;
  onLogout: () => void;
}

export function AppHeader({ user, health, syncingSession = false, onLogout }: AppHeaderProps) {
  const location = useLocation();
  const { theme, toggleTheme } = useTheme();
  const [statusOpen, setStatusOpen] = useState(false);

  const isWorkspace = location.pathname === '/' || location.pathname.startsWith('/scans/');
  const isHistory = location.pathname === '/history';
  const initial = (user.email?.[0] ?? 'U').toUpperCase();

  return (
    <header className="sticky top-0 z-30 h-14 border-b border-tp-border bg-tp-surface/95 backdrop-blur-md">
      <div className="mx-auto flex h-full max-w-[1680px] items-center justify-between gap-2 px-3 sm:gap-4 sm:px-6">
        <div className="flex items-center gap-2 sm:gap-5 shrink-0">
          <Link
            to="/"
            className="flex items-center gap-1.5 sm:gap-2.5 font-display text-sm sm:text-[15px] font-bold tracking-tight text-tp-ink shrink-0"
          >
            <BrandMark className="h-5 w-5 sm:h-6 sm:w-6" />
            <span>TrustPatch</span>
          </Link>

          <span className="hidden h-4 w-px bg-tp-border sm:inline-block" aria-hidden="true" />

          <nav className="flex items-center gap-1 shrink-0" aria-label="Primary navigation">
            <Link
              to="/"
              className={`inline-flex items-center gap-1 sm:gap-1.5 rounded-btn px-2 sm:px-3 py-1.5 text-[11px] sm:text-xs font-medium whitespace-nowrap transition ${
                isWorkspace
                  ? 'bg-tp-surfaceAlt text-tp-ink font-semibold border border-tp-borderStrong shadow-sm'
                  : 'text-tp-muted hover:text-tp-ink hover:bg-tp-surfaceAlt/60'
              }`}
            >
              <Terminal className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              Studio
            </Link>
            <Link
              to="/history"
              className={`inline-flex items-center gap-1 sm:gap-1.5 rounded-btn px-2 sm:px-3 py-1.5 text-[11px] sm:text-xs font-medium whitespace-nowrap transition ${
                isHistory
                  ? 'bg-tp-surfaceAlt text-tp-ink font-semibold border border-tp-borderStrong shadow-sm'
                  : 'text-tp-muted hover:text-tp-ink hover:bg-tp-surfaceAlt/60'
              }`}
            >
              <History className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>History</span>
              <span className="hidden sm:inline">&amp; Audit</span>
            </Link>
          </nav>
        </div>

        <div className="flex items-center gap-1.5 sm:gap-2.5 shrink-0">
          {!health && syncingSession && (
            <div className="hidden lg:inline-flex items-center gap-2 rounded-full border border-tp-border bg-tp-surfaceAlt/70 px-3 py-1 text-[11px] font-medium whitespace-nowrap text-tp-muted">
              <span className="h-2 w-2 rounded-full bg-amber-500 animate-pulse" aria-hidden="true" />
              <span>Waking server…</span>
            </div>
          )}

          {health && (
            <div className="relative hidden lg:block">
              <button
                type="button"
                onClick={() => setStatusOpen((v) => !v)}
                className="inline-flex items-center gap-2 rounded-full border border-tp-border bg-tp-surfaceAlt/70 px-3 py-1 text-[11px] font-medium whitespace-nowrap text-tp-muted hover:border-tp-borderStrong hover:text-tp-ink transition"
              >
                <span className="h-2 w-2 rounded-full bg-tp-accent" aria-hidden="true" />
                <span>Engines Ready</span>
                <Activity className="h-3 w-3 text-tp-subtle" aria-hidden="true" />
              </button>

              {statusOpen && (
                <div className="absolute right-0 mt-2 w-64 rounded-card border border-tp-border bg-tp-surface p-3 shadow-elevated text-xs z-40">
                  <div className="flex items-center justify-between border-b border-tp-border pb-2 mb-2">
                    <span className="font-semibold text-tp-ink">Analyzer Runtime</span>
                    <span className="font-mono text-[10px] text-tp-accent">v{health.version}</span>
                  </div>
                  <dl className="space-y-1.5 text-[11px]">
                    <div className="flex items-center justify-between">
                      <dt className="text-tp-muted">Bandit</dt>
                      <dd className="font-mono text-tp-ink">
                        {health.analyzers.bandit !== 'unavailable' ? 'Active' : 'Unavailable'}
                      </dd>
                    </div>
                    <div className="flex items-center justify-between">
                      <dt className="text-tp-muted">Semgrep</dt>
                      <dd className="font-mono text-tp-ink">
                        {health.analyzers.semgrep !== 'unavailable' ? 'Active' : 'Local fallback'}
                      </dd>
                    </div>
                    <div className="flex items-center justify-between">
                      <dt className="text-tp-muted">AST Engine</dt>
                      <dd className="font-mono text-tp-ink">v{health.analyzers.ast}</dd>
                    </div>
                    <div className="flex items-center justify-between border-t border-tp-border pt-1.5 mt-1.5">
                      <dt className="text-tp-muted">Explanation AI</dt>
                      <dd className="font-mono text-tp-ink">
                        {health.llm_provider === 'none' ? 'Offline templates' : health.llm_provider}
                      </dd>
                    </div>
                  </dl>
                </div>
              )}
            </div>
          )}

          <button
            type="button"
            onClick={toggleTheme}
            aria-label={theme === 'light' ? 'Switch to dark mode' : 'Switch to light mode'}
            title={theme === 'light' ? 'Switch to dark mode' : 'Switch to light mode'}
            className="inline-flex h-8 w-8 items-center justify-center rounded-btn border border-tp-border bg-tp-surface text-tp-muted hover:bg-tp-surfaceAlt hover:text-tp-ink transition"
          >
            {theme === 'light' ? (
              <Moon className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <Sun className="h-3.5 w-3.5" aria-hidden="true" />
            )}
          </button>

          <div className="hidden sm:flex items-center gap-2 rounded-full border border-tp-border bg-tp-surfaceAlt/50 pl-1.5 pr-3 py-1">
            <span className="flex h-5 w-5 items-center justify-center rounded-full bg-tp-primary text-[10px] font-bold text-tp-primaryInk">
              {initial}
            </span>
            <span className="max-w-[160px] truncate text-xs font-medium text-tp-ink">
              {user.email}
            </span>
          </div>

          <button
            type="button"
            onClick={onLogout}
            aria-label="Log out"
            className="inline-flex items-center gap-1.5 rounded-btn border border-tp-border bg-tp-surface px-2.5 py-1.5 text-xs font-medium text-tp-muted hover:bg-tp-surfaceAlt hover:text-tp-ink transition"
          >
            <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
            <span className="hidden sm:inline">Logout</span>
          </button>
        </div>
      </div>
    </header>
  );
}
