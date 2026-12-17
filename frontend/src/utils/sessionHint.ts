import type { User } from '../types/api';

const SESSION_USER_KEY = 'tp_session_user';
const OAUTH_PENDING_KEY = 'tp_oauth_pending';

/** Read the non-sensitive cached display user hint from localStorage. */
export function readCachedUser(): User | null {
  try {
    const raw = window.localStorage.getItem(SESSION_USER_KEY);
    if (!raw) return null;
    const parsed: unknown = JSON.parse(raw);
    if (
      parsed &&
      typeof parsed === 'object' &&
      typeof (parsed as User).id === 'string' &&
      typeof (parsed as User).email === 'string'
    ) {
      return { id: (parsed as User).id, email: (parsed as User).email };
    }
    return null;
  } catch {
    return null;
  }
}

/** Persist or clear the non-sensitive cached display user hint. */
export function writeCachedUser(user: User | null): void {
  try {
    if (user) {
      window.localStorage.setItem(
        SESSION_USER_KEY,
        JSON.stringify({ id: user.id, email: user.email })
      );
    } else {
      window.localStorage.removeItem(SESSION_USER_KEY);
    }
  } catch {
    /* ignore storage errors in restricted contexts */
  }
}

/** Check whether the browser is returning from a Google OAuth redirect. */
export function readOAuthPending(): boolean {
  try {
    return window.sessionStorage.getItem(OAUTH_PENDING_KEY) === '1';
  } catch {
    return false;
  }
}

/** Mark or clear an in-flight Google OAuth sign-in redirect. */
export function writeOAuthPending(pending: boolean): void {
  try {
    if (pending) {
      window.sessionStorage.setItem(OAUTH_PENDING_KEY, '1');
    } else {
      window.sessionStorage.removeItem(OAUTH_PENDING_KEY);
    }
  } catch {
    /* ignore storage errors in restricted contexts */
  }
}
