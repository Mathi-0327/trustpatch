import { useState } from 'react';
import { ArrowLeft, CheckCircle2, Eye, EyeOff, KeyRound, Moon, Sun } from 'lucide-react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, ApiError } from '../api/client';
import { BrandMark } from '../components/BrandMark';
import { useTheme } from '../context/ThemeContext';

export function ResetPasswordPage() {
  const { theme, toggleTheme } = useTheme();
  const [searchParams] = useSearchParams();
  const token = (searchParams.get('token') ?? '').trim();

  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [doneMessage, setDoneMessage] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!token) {
      setError('Reset link is missing its security token. Request a new reset link.');
      return;
    }
    if (newPassword.length < 10) {
      setError('Password must be at least 10 characters.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    setBusy(true);
    try {
      const res = await api.resetPassword(token, newPassword);
      setDoneMessage(res.message);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to reset password');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-tp-bg text-tp-ink flex flex-col">
      <header className="border-b border-tp-border bg-tp-surface/90 backdrop-blur-md">
        <div className="mx-auto flex h-14 max-w-6xl items-center justify-between px-6">
          <Link
            to="/"
            className="flex items-center gap-2.5 font-display text-[15px] font-bold tracking-tight"
          >
            <BrandMark className="h-6 w-6" />
            <span>TrustPatch</span>
          </Link>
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
        </div>
      </header>

      <main className="flex-1 flex items-center justify-center px-6 py-12">
        <div className="w-full max-w-md rounded-card border border-tp-border bg-tp-surface p-6 sm:p-7 shadow-elevated space-y-5">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-btn border border-tp-border bg-tp-surfaceAlt text-tp-ink">
              <KeyRound className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <h1 className="font-display text-lg font-bold text-tp-ink">Set a new password</h1>
              <p className="text-xs text-tp-muted">
                Choose a strong password (minimum 10 characters).
              </p>
            </div>
          </div>

          {doneMessage ? (
            <div className="space-y-4">
              <div
                role="status"
                className="flex items-start gap-2 rounded-btn border border-tp-accent/40 bg-tp-accent/10 px-3.5 py-3 text-xs text-tp-accent"
              >
                <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" aria-hidden="true" />
                <span>{doneMessage}</span>
              </div>
              <Link
                to="/"
                className="inline-flex w-full items-center justify-center gap-1.5 rounded-btn bg-tp-primary py-2.5 text-sm font-semibold text-tp-primaryInk hover:opacity-90 transition"
              >
                <ArrowLeft className="h-4 w-4" aria-hidden="true" />
                Back to Sign in
              </Link>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label htmlFor="reset-pw" className="block text-xs font-medium text-tp-ink">
                  New password <span className="font-normal text-tp-muted">(min 10 chars)</span>
                </label>
                <div className="relative mt-1.5">
                  <input
                    id="reset-pw"
                    type={showPassword ? 'text' : 'password'}
                    required
                    minLength={10}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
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

              <div>
                <label htmlFor="reset-pw-confirm" className="block text-xs font-medium text-tp-ink">
                  Confirm new password
                </label>
                <input
                  id="reset-pw-confirm"
                  type={showPassword ? 'text' : 'password'}
                  required
                  minLength={10}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="mt-1.5 w-full rounded-btn border border-tp-border bg-tp-bg px-3 py-2 text-sm text-tp-ink placeholder-tp-subtle focus:border-tp-borderStrong focus:outline-none focus:ring-2 focus:ring-tp-ink/15"
                />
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
                {busy ? 'Updating password…' : 'Update password'}
              </button>

              <Link
                to="/"
                className="block text-center text-xs font-medium text-tp-muted hover:text-tp-ink transition"
              >
                Return to Sign in
              </Link>
            </form>
          )}
        </div>
      </main>
    </div>
  );
}
