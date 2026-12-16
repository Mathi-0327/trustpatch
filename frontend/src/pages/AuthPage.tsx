import { useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  Eye,
  EyeOff,
  Lock,
  Moon,
  Search,
  ShieldCheck,
  Sparkles,
  Sun,
  Wrench,
} from 'lucide-react';
import { api, ApiError } from '../api/client';
import { useTheme } from '../context/ThemeContext';
import type { User } from '../types/api';
import { BrandMark } from '../components/BrandMark';

interface AuthPageProps {
  onAuthenticated: (user: User, loadDemoSample?: boolean) => void;
  notice?: string;
}

const PIPELINE_STEPS = [
  {
    num: '01',
    title: 'Detect',
    desc: 'Bandit, Semgrep rules, and multi-language AST scanning run safely on static files without executing code.',
    Icon: Search,
  },
  {
    num: '02',
    title: 'Explain',
    desc: 'Plain-English breakdowns, human-impact stories, and CWE context with secrets masked before any AI call.',
    Icon: Sparkles,
  },
  {
    num: '03',
    title: 'Fix',
    desc: 'Review minimal, auditable unified diffs side-by-side. Nothing changes in your source without approval.',
    Icon: Wrench,
  },
  {
    num: '04',
    title: 'Verify',
    desc: 'Patches apply to an isolated copy and re-run the exact same analyzers to prove the vulnerability is gone.',
    Icon: CheckCircle2,
  },
];

const SUPPORTED_STACK = [
  'Python',
  'JavaScript',
  'TypeScript',
  'Go',
  'Java',
  'C / C++',
  'C#',
  'Rust',
  'PHP',
  'SQL',
  'Shell',
  'YAML',
];

export function AuthPage({ onAuthenticated, notice }: AuthPageProps) {
  const { theme, toggleTheme } = useTheme();
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      if (mode === 'register') {
        await api.register(email, password);
      }
      const user = await api.login(email, password);
      onAuthenticated(user, false);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Authentication failed');
    } finally {
      setBusy(false);
    }
  };

  const handleDemo = async () => {
    setError(null);
    setBusy(true);
    try {
      const user = await api.demoLogin();
      onAuthenticated(user, true);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Demo login failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-tp-bg text-tp-ink flex flex-col">
      <header className="border-b border-tp-border bg-tp-surface/90 backdrop-blur-md sticky top-0 z-20">
        <div className="mx-auto flex h-14 max-w-6xl items-center justify-between px-6">
          <div className="flex items-center gap-2.5 font-display text-[15px] font-bold tracking-tight">
            <BrandMark className="h-6 w-6" />
            <span>TrustPatch</span>
          </div>

          <nav className="hidden md:flex items-center gap-6 text-xs font-medium text-tp-muted">
            <a href="#workflow" className="hover:text-tp-ink transition">
              Workflow
            </a>
            <a href="#languages" className="hover:text-tp-ink transition">
              Supported Languages
            </a>
            <span className="inline-flex items-center gap-1.5 text-tp-accent font-medium">
              <Lock className="h-3.5 w-3.5" aria-hidden="true" />
              Zero Code Execution
            </span>
          </nav>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={toggleTheme}
              aria-label={theme === 'light' ? 'Switch to dark mode' : 'Switch to light mode'}
              className="inline-flex h-8 w-8 items-center justify-center rounded-btn border border-tp-border bg-tp-surface text-tp-muted hover:bg-tp-surfaceAlt hover:text-tp-ink transition"
            >
              {theme === 'light' ? (
                <Moon className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <Sun className="h-3.5 w-3.5" aria-hidden="true" />
              )}
            </button>
            <button
              type="button"
              onClick={handleDemo}
              disabled={busy}
              className="inline-flex items-center gap-1.5 rounded-btn bg-tp-primary px-3.5 py-1.5 text-xs font-semibold text-tp-primaryInk hover:opacity-90 transition disabled:opacity-50"
            >
              Launch Demo
              <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1">
        <section className="mx-auto max-w-6xl px-6 py-12 lg:py-20">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 items-center">
            <div className="lg:col-span-7 space-y-7">
              <div className="inline-flex items-center gap-2 rounded-full border border-tp-border bg-tp-surface px-3.5 py-1 text-xs font-medium text-tp-muted shadow-card">
                <span className="h-2 w-2 rounded-full bg-tp-accent" aria-hidden="true" />
                Deterministic SAST · Plain-Language Remediation · Re-Scan Proof
              </div>

              <h1 className="font-display text-4xl sm:text-5xl font-extrabold tracking-tight text-tp-ink leading-[1.1]">
                AI Can Write Your Code. TrustPatch Proves It&apos;s Safe.
              </h1>

              <p className="max-w-xl text-base text-tp-muted leading-relaxed">
                Audit code across 14 languages before it ships. Rules detect every vulnerability
                deterministically, plain-language cards explain real-world impact, and every patch is
                verified on an isolated copy before you accept it.
              </p>

              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  onClick={handleDemo}
                  disabled={busy}
                  className="inline-flex items-center gap-2 rounded-btn bg-tp-primary px-5 py-2.5 text-sm font-semibold text-tp-primaryInk hover:opacity-90 transition shadow-card disabled:opacity-50"
                >
                  Try interactive demo sample
                  <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </button>
                <a
                  href="#workflow"
                  className="inline-flex items-center gap-2 rounded-btn border border-tp-border bg-tp-surface px-4 py-2.5 text-sm font-medium text-tp-ink hover:bg-tp-surfaceAlt transition"
                >
                  See how verification works
                </a>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 pt-4 border-t border-tp-border">
                <div className="flex items-start gap-2.5">
                  <ShieldCheck className="h-4 w-4 text-tp-accent mt-0.5 shrink-0" aria-hidden="true" />
                  <div>
                    <div className="text-xs font-semibold text-tp-ink">Rules Detect</div>
                    <div className="text-xs text-tp-muted">Bandit, Semgrep &amp; AST</div>
                  </div>
                </div>
                <div className="flex items-start gap-2.5">
                  <Lock className="h-4 w-4 text-tp-accent mt-0.5 shrink-0" aria-hidden="true" />
                  <div>
                    <div className="text-xs font-semibold text-tp-ink">Offline Ready</div>
                    <div className="text-xs text-tp-muted">Zero external keys needed</div>
                  </div>
                </div>
                <div className="flex items-start gap-2.5">
                  <CheckCircle2 className="h-4 w-4 text-tp-accent mt-0.5 shrink-0" aria-hidden="true" />
                  <div>
                    <div className="text-xs font-semibold text-tp-ink">Verified Diffs</div>
                    <div className="text-xs text-tp-muted">SHA-256 &amp; re-scan proof</div>
                  </div>
                </div>
              </div>
            </div>

            <div className="lg:col-span-5">
              <div className="rounded-card border border-tp-border bg-tp-surface p-6 sm:p-7 shadow-elevated space-y-5">
                <div>
                  <h2 className="font-display text-lg font-bold text-tp-ink">
                    {mode === 'login' ? 'Sign in to Studio' : 'Create your workspace'}
                  </h2>
                  <p className="mt-1 text-xs text-tp-muted">
                    Access your scan history, audit logs, and verification reports.
                  </p>
                </div>

                {notice && (
                  <div
                    role="status"
                    className="rounded-btn border border-tp-borderStrong bg-tp-surfaceAlt px-3 py-2 text-xs text-tp-ink"
                  >
                    {notice}
                  </div>
                )}

                <div className="grid grid-cols-2 rounded-btn border border-tp-border bg-tp-surfaceAlt p-1">
                  <button
                    type="button"
                    onClick={() => {
                      setMode('login');
                      setError(null);
                    }}
                    className={`rounded-[5px] py-1.5 text-xs font-semibold transition ${
                      mode === 'login'
                        ? 'bg-tp-surface text-tp-ink shadow-sm'
                        : 'text-tp-muted hover:text-tp-ink'
                    }`}
                  >
                    Sign in
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setMode('register');
                      setError(null);
                    }}
                    className={`rounded-[5px] py-1.5 text-xs font-semibold transition ${
                      mode === 'register'
                        ? 'bg-tp-surface text-tp-ink shadow-sm'
                        : 'text-tp-muted hover:text-tp-ink'
                    }`}
                  >
                    Create account
                  </button>
                </div>

                <form onSubmit={handleSubmit} className="space-y-4">
                  <div>
                    <label htmlFor="auth-email" className="block text-xs font-medium text-tp-ink">
                      Work or developer email
                    </label>
                    <input
                      id="auth-email"
                      type="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="developer@company.com"
                      className="mt-1.5 w-full rounded-btn border border-tp-border bg-tp-bg px-3 py-2 text-sm text-tp-ink placeholder-tp-subtle focus:border-tp-borderStrong focus:outline-none focus:ring-2 focus:ring-tp-ink/15"
                    />
                  </div>

                  <div>
                    <label htmlFor="auth-password" className="block text-xs font-medium text-tp-ink">
                      Password{' '}
                      {mode === 'register' && (
                        <span className="font-normal text-tp-muted">(min 10 chars)</span>
                      )}
                    </label>
                    <div className="relative mt-1.5">
                      <input
                        id="auth-password"
                        type={showPassword ? 'text' : 'password'}
                        required
                        minLength={mode === 'register' ? 10 : 1}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder="••••••••••••"
                        className="w-full rounded-btn border border-tp-border bg-tp-bg px-3 py-2 pr-9 text-sm text-tp-ink placeholder-tp-subtle focus:border-tp-borderStrong focus:outline-none focus:ring-2 focus:ring-tp-ink/15"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword((v) => !v)}
                        aria-label={showPassword ? 'Hide password' : 'Show password'}
                        className="absolute right-2.5 top-1/2 -translate-y-1/2 text-tp-subtle hover:text-tp-ink"
                      >
                        {showPassword ? (
                          <EyeOff className="h-4 w-4" aria-hidden="true" />
                        ) : (
                          <Eye className="h-4 w-4" aria-hidden="true" />
                        )}
                      </button>
                    </div>
                  </div>

                  {error && (
                    <div
                      role="alert"
                      className="rounded-btn border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-600 dark:text-red-300"
                    >
                      {error}
                    </div>
                  )}

                  <button
                    type="submit"
                    disabled={busy}
                    className="w-full rounded-btn bg-tp-primary py-2.5 text-sm font-semibold text-tp-primaryInk hover:opacity-90 transition disabled:opacity-50"
                  >
                    {busy ? 'Please wait…' : mode === 'login' ? 'Sign in' : 'Register & Sign in'}
                  </button>
                </form>

                <div className="relative flex items-center">
                  <div className="flex-grow border-t border-tp-border" />
                  <span className="mx-3 text-[11px] uppercase tracking-wider text-tp-subtle">
                    or instant sandbox
                  </span>
                  <div className="flex-grow border-t border-tp-border" />
                </div>

                <button
                  type="button"
                  onClick={handleDemo}
                  disabled={busy}
                  className="w-full rounded-btn border border-tp-accent/40 bg-tp-accent/10 py-2.5 text-sm font-semibold text-tp-accent hover:bg-tp-accent/15 transition disabled:opacity-50"
                >
                  Try demo sample (no signup required)
                </button>
              </div>
            </div>
          </div>
        </section>

        <section id="workflow" className="border-t border-tp-border bg-tp-surface/60 py-14">
          <div className="mx-auto max-w-6xl px-6 space-y-8">
            <div className="max-w-2xl">
              <div className="text-xs font-semibold uppercase tracking-wider text-tp-accent">
                Closed-Loop Verification
              </div>
              <h2 className="mt-1 font-display text-2xl font-bold text-tp-ink">
                Every finding goes from detection to cryptographic proof.
              </h2>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              {PIPELINE_STEPS.map(({ num, title, desc, Icon }) => (
                <div
                  key={title}
                  className="rounded-card border border-tp-border bg-tp-surface p-5 shadow-card flex flex-col justify-between"
                >
                  <div>
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-semibold text-tp-subtle">{num}</span>
                      <Icon className="h-4 w-4 text-tp-ink" aria-hidden="true" />
                    </div>
                    <h3 className="mt-4 font-display text-base font-bold text-tp-ink">{title}</h3>
                    <p className="mt-1.5 text-xs text-tp-muted leading-relaxed">{desc}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>

        <section id="languages" className="border-t border-tp-border py-10">
          <div className="mx-auto max-w-6xl px-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="text-xs font-medium text-tp-muted">
              Static analysis coverage across modern languages:
            </div>
            <div className="flex flex-wrap gap-1.5">
              {SUPPORTED_STACK.map((lang) => (
                <span
                  key={lang}
                  className="rounded-md border border-tp-border bg-tp-surface px-2.5 py-1 font-mono text-[11px] text-tp-ink"
                >
                  {lang}
                </span>
              ))}
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}
