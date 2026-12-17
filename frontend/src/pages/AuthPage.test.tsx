import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { ApiError, api } from '../api/client';
import { ThemeProvider } from '../context/ThemeContext';
import { AuthPage } from './AuthPage';
import { ResetPasswordPage } from './ResetPasswordPage';

describe('AuthPage and ResetPasswordPage', () => {
  it('renders Continue with Google and switches to Forgot password mode', () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <ThemeProvider>
        <QueryClientProvider client={qc}>
          <MemoryRouter initialEntries={['/']}>
            <AuthPage onAuthenticated={vi.fn()} />
          </MemoryRouter>
        </QueryClientProvider>
      </ThemeProvider>
    );

    expect(screen.getByRole('button', { name: /Continue with Google/i })).toBeInTheDocument();
    const forgotBtn = screen.getByRole('button', { name: /Forgot password\?/i });
    fireEvent.click(forgotBtn);
    expect(screen.getByRole('heading', { name: /Reset your password/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Send reset link/i })).toBeInTheDocument();
  });

  it('validates matching passwords on ResetPasswordPage', () => {
    render(
      <ThemeProvider>
        <MemoryRouter initialEntries={['/reset-password?token=testtoken1234567890']}>
          <ResetPasswordPage />
        </MemoryRouter>
      </ThemeProvider>
    );

    fireEvent.change(screen.getByLabelText(/^New password/i), {
      target: { value: 'StrongPassword#2026' },
    });
    fireEvent.change(screen.getByLabelText(/Confirm new password/i), {
      target: { value: 'DifferentPass#2026' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Update password/i }));
    expect(screen.getByRole('alert')).toHaveTextContent(/Passwords do not match/i);
  });

  it('offers Switch to Sign in when register returns EMAIL_EXISTS', async () => {
    vi.spyOn(api, 'register').mockRejectedValueOnce(
      new ApiError(409, 'EMAIL_EXISTS', 'Unable to register with this email')
    );
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });

    render(
      <ThemeProvider>
        <QueryClientProvider client={qc}>
          <MemoryRouter initialEntries={['/']}>
            <AuthPage onAuthenticated={vi.fn()} />
          </MemoryRouter>
        </QueryClientProvider>
      </ThemeProvider>
    );

    fireEvent.click(screen.getByRole('button', { name: /Create account/i }));
    fireEvent.change(screen.getByLabelText(/Work or developer email/i), {
      target: { value: 'existing@example.com' },
    });
    fireEvent.change(screen.getByLabelText(/^Password/i), {
      target: { value: 'StrongPassword#2026' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Register & Sign in/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/Unable to register with this email/i);
    });
    fireEvent.click(screen.getByRole('button', { name: /Switch to Sign in/i }));
    expect(screen.getByRole('heading', { name: /Sign in to Studio/i })).toBeInTheDocument();
  });
});
