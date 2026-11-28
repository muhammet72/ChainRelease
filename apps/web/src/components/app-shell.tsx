'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  Bell,
  FileCode2,
  FolderGit2,
  GitBranch,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Rocket,
  Settings,
  ShieldAlert,
  X,
} from 'lucide-react';
import { apiRequest } from '@/lib/api';
import { ChainReleaseLogo } from './logo';
import { useAuth } from './providers';
import { cn } from './ui';

const NAV_ITEMS = [
  { href: '/dashboard', label: 'Overview', icon: LayoutDashboard },
  { href: '/projects', label: 'Projects', icon: FolderGit2 },
  { href: '/contracts', label: 'Contracts', icon: FileCode2 },
  { href: '/security', label: 'Security Analysis', icon: ShieldAlert },
  { href: '/releases', label: 'Releases', icon: Rocket },
  { href: '/monitoring', label: 'Monitoring', icon: Activity },
  { href: '/notifications', label: 'Notifications', icon: Bell },
  { href: '/integrations', label: 'Integrations', icon: GitBranch },
  { href: '/api-keys', label: 'API Keys', icon: KeyRound },
  { href: '/settings', label: 'Settings', icon: Settings },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const { session, hydrated, setActiveOrgId, logout } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => {
    if (hydrated && !session) {
      router.replace('/login');
    }
  }, [hydrated, session, router]);

  const orgsQuery = useQuery({
    queryKey: ['organizations'],
    queryFn: () =>
      apiRequest<Array<{ id: string; name: string; slug: string; role: string }>>(
        '/organizations',
      ),
    enabled: Boolean(session),
  });

  const notifsQuery = useQuery({
    queryKey: ['notifications', session?.activeOrgId],
    queryFn: () =>
      apiRequest<Array<{ id: string; isRead: boolean }>>(
        `/organizations/${session?.activeOrgId}/notifications`,
      ),
    enabled: Boolean(session?.activeOrgId),
  });

  const unreadCount = (notifsQuery.data ?? []).filter((n) => !n.isRead).length;

  if (!hydrated || !session) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#09090b] text-sm text-zinc-400">
        Initializing ChainRelease control plane...
      </div>
    );
  }

  return (
    <div className="flex min-h-screen bg-[#09090b] text-zinc-100">
      {/* Desktop Sidebar */}
      <aside
        className={cn(
          'fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-zinc-800/80 bg-[#0d0d11] transition-transform lg:sticky lg:top-0 lg:h-screen lg:translate-x-0',
          mobileOpen ? 'translate-x-0' : '-translate-x-full',
        )}
      >
        <div className="flex h-14 items-center justify-between border-b border-zinc-800/80 px-4">
          <Link href="/dashboard" className="flex items-center">
            <ChainReleaseLogo size="sm" showWordmark showSubtext />
          </Link>
          <button
            className="text-zinc-400 lg:hidden"
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="border-b border-zinc-800/80 p-3">
          <label className="mb-1 block text-[10px] font-medium uppercase tracking-wider text-zinc-500">
            Organization
          </label>
          <select
            value={session.activeOrgId}
            onChange={(e) => setActiveOrgId(e.target.value)}
            className="w-full rounded-md border border-zinc-800 bg-[#141419] px-2.5 py-1.5 text-xs font-medium text-zinc-200 focus:border-emerald-500 focus:outline-none"
          >
            {(orgsQuery.data ?? []).map((o) => (
              <option key={o.id} value={o.id}>
                {o.name} ({o.role})
              </option>
            ))}
          </select>
        </div>

        <nav className="flex-1 space-y-0.5 overflow-y-auto px-2.5 py-3">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
            return (
              <Link
                key={item.href}
                href={item.href}
                onClick={() => setMobileOpen(false)}
                className={cn(
                  'flex items-center justify-between rounded-md px-2.5 py-2 text-xs font-medium transition-colors',
                  active
                    ? 'bg-emerald-500/10 text-emerald-400 ring-1 ring-emerald-500/20'
                    : 'text-zinc-400 hover:bg-zinc-800/50 hover:text-zinc-100',
                )}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="h-4 w-4" />
                  {item.label}
                </span>
                {item.href === '/notifications' && unreadCount > 0 && (
                  <span className="rounded-full bg-rose-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-rose-400">
                    {unreadCount}
                  </span>
                )}
              </Link>
            );
          })}
        </nav>

        <div className="border-t border-zinc-800/80 p-3">
          <div className="mb-2 truncate text-xs font-medium text-zinc-200">
            {session.user.fullName}
          </div>
          <div className="mb-3 truncate font-mono text-[11px] text-zinc-500">
            {session.user.email}
          </div>
          <button
            onClick={() => {
              logout();
              router.replace('/login');
            }}
            className="flex w-full items-center justify-center gap-2 rounded-md border border-zinc-800 bg-zinc-900/70 px-2.5 py-1.5 text-xs text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign Out
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 items-center justify-between border-b border-zinc-800/80 bg-[#0d0d11]/70 px-4 backdrop-blur lg:px-6">
          <button
            className="rounded-md border border-zinc-800 p-1.5 text-zinc-400 lg:hidden"
            onClick={() => setMobileOpen(true)}
            aria-label="Open navigation"
          >
            <Menu className="h-4 w-4" />
          </button>
          <div className="hidden items-center gap-2 text-xs text-zinc-400 sm:flex">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            <span>Read-Only Non-Custodial Control Plane</span>
          </div>
          <div className="flex items-center gap-3 text-xs text-zinc-400">
            <Link
              href="/notifications"
              className="flex items-center gap-1.5 rounded-md border border-zinc-800 bg-[#141419] px-2.5 py-1 hover:border-zinc-700"
            >
              <Bell className="h-3.5 w-3.5 text-zinc-400" />
              <span>{unreadCount} alerts</span>
            </Link>
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 p-4 lg:p-6">{children}</main>
      </div>
    </div>
  );
}
