'use client';

import React, { createContext, useContext, useEffect, useState } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { API_BASE_URL, loadSession, saveSession, type SessionState } from '@/lib/api';

interface AuthContextValue {
  session: SessionState | null;
  hydrated: boolean;
  setSession: (next: SessionState | null) => void;
  setActiveOrgId: (orgId: string) => void;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function Providers({ children }: { children: React.ReactNode }) {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            retry: 1,
            refetchOnWindowFocus: false,
          },
        },
      }),
  );

  const [session, setSessionState] = useState<SessionState | null>(null);
  const [hydrated, setHydrated] = useState(false);

  useEffect(() => {
    setSessionState(loadSession());
    setHydrated(true);
  }, []);

  const setSession = (next: SessionState | null) => {
    saveSession(next);
    setSessionState(next);
    if (!next) {
      queryClient.clear();
    }
  };

  const setActiveOrgId = (orgId: string) => {
    if (!session) return;
    const updated = { ...session, activeOrgId: orgId };
    saveSession(updated);
    setSessionState(updated);
    queryClient.invalidateQueries();
  };

  const logout = () => {
    const refreshToken = session?.refreshToken;
    if (refreshToken) {
      void fetch(`${API_BASE_URL}/auth/logout`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refreshToken }),
      }).catch(() => undefined);
    }
    setSession(null);
  };

  return (
    <QueryClientProvider client={queryClient}>
      <AuthContext.Provider
        value={{ session, hydrated, setSession, setActiveOrgId, logout }}
      >
        {children}
      </AuthContext.Provider>
    </QueryClientProvider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside Providers');
  }
  return ctx;
}
