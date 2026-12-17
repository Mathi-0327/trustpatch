import { render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { ApiError, api } from './api/client';
import { writeCachedUser, writeOAuthPending } from './utils/sessionHint';

describe('App fast non-blocking boot and entrance', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it('renders AuthPage immediately without waiting for slow /api/auth/me', () => {
    vi.spyOn(api, 'me').mockImplementation(() => new Promise(() => {}));
    vi.spyOn(api, 'health').mockImplementation(() => new Promise(() => {}));

    const { container } = render(<App />);

    expect(
      screen.getByRole('heading', { name: /AI Can Write Your Code\. TrustPatch Proves It's Safe\./i })
    ).toBeInTheDocument();
    expect(screen.queryByText(/Loading TrustPatch Studio/i)).not.toBeInTheDocument();

    // Entrance overlay is non-blocking (pointer-events-none) and hidden from assistive tech
    const entranceVeil = container.querySelector('.tp-entrance-veil');
    expect(entranceVeil).not.toBeNull();
    expect(entranceVeil).toHaveClass('pointer-events-none');
    expect(entranceVeil).toHaveAttribute('aria-hidden', 'true');
  });

  it('renders Workspace immediately for cached user and falls back to AuthPage on 401', async () => {
    writeCachedUser({ id: 'u-1', email: 'cached@trustpatch.local' });
    writeOAuthPending(false);

    vi.spyOn(api, 'me').mockRejectedValue(
      new ApiError(401, 'UNAUTHORIZED', 'Authentication required')
    );
    vi.spyOn(api, 'health').mockResolvedValue({
      status: 'ok',
      version: '1.0.0',
      analyzers: { bandit: '1.9.4', semgrep: 'unavailable', ast: '1.0' },
      llm_provider: 'none',
    });

    render(<App />);

    // Cached user enters workspace immediately without waiting
    expect(await screen.findByText('cached@trustpatch.local')).toBeInTheDocument();

    // Once /api/auth/me rejects with 401, it clears cache and returns to AuthPage
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /Sign in to Studio/i })).toBeInTheDocument();
    });
    expect(window.localStorage.getItem('tp_session_user')).toBeNull();
  });
});
