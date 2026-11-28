'use client';

import type { ApiResponse } from '@chainrelease/shared';

export const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL || 'http://localhost:4000/api/v1';

export interface SessionState {
  accessToken: string;
  refreshToken: string;
  activeOrgId: string;
  user: {
    id: string;
    email: string;
    fullName: string;
  };
}

const SESSION_KEY = 'chainrelease_session_v1';

export function loadSession(): SessionState | null {
  if (typeof window === 'undefined') return null;
  try {
    const raw = window.localStorage.getItem(SESSION_KEY);
    if (!raw) return null;
    return JSON.parse(raw) as SessionState;
  } catch {
    return null;
  }
}

export function saveSession(session: SessionState | null): void {
  if (typeof window === 'undefined') return;
  if (!session) {
    window.localStorage.removeItem(SESSION_KEY);
  } else {
    window.localStorage.setItem(SESSION_KEY, JSON.stringify(session));
  }
}

export class ApiClientError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
    public readonly details?: unknown,
  ) {
    super(message);
  }
}

async function tryRefreshSession(session: SessionState): Promise<SessionState | null> {
  try {
    const res = await fetch(`${API_BASE_URL}/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: session.refreshToken }),
    });
    if (!res.ok) return null;
    const json = (await res.json()) as ApiResponse<{
      accessToken: string;
      refreshToken: string;
    }>;
    if (!json.success) return null;
    const next: SessionState = {
      ...session,
      accessToken: json.data.accessToken,
      refreshToken: json.data.refreshToken,
    };
    saveSession(next);
    return next;
  } catch {
    return null;
  }
}

export async function apiRequest<T>(
  path: string,
  options: {
    method?: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
    body?: unknown;
    token?: string;
  } = {},
): Promise<T> {
  let session = loadSession();
  const token = options.token ?? session?.accessToken;

  const execFetch = async (bearer?: string) => {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    if (bearer) {
      headers.Authorization = `Bearer ${bearer}`;
    }
    return fetch(`${API_BASE_URL}${path}`, {
      method: options.method ?? 'GET',
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
  };

  let res = await execFetch(token);
  if (res.status === 401 && session && !options.token) {
    const refreshed = await tryRefreshSession(session);
    if (refreshed) {
      session = refreshed;
      res = await execFetch(refreshed.accessToken);
    } else {
      saveSession(null);
    }
  }

  const json = (await res.json().catch(() => ({
    success: false,
    error: { code: 'PARSE_ERROR', message: 'Invalid JSON response from API' },
  }))) as ApiResponse<T>;

  if (!res.ok || !json.success) {
    const err = !json.success
      ? json.error
      : { code: `HTTP_${res.status}`, message: `Request failed with status ${res.status}` };
    throw new ApiClientError(res.status, err.code, err.message, err.details);
  }

  return json.data;
}
