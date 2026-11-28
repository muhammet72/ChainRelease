'use client';

import React from 'react';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import {
  Bar,
  BarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Activity,
  FileCode2,
  FolderGit2,
  Rocket,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { AppShell } from '@/components/app-shell';
import { useAuth } from '@/components/providers';
import {
  Badge,
  Card,
  EmptyState,
  ErrorBanner,
  LoadingState,
  PageHeader,
  truncateHash,
} from '@/components/ui';
import { apiRequest } from '@/lib/api';

interface OverviewResponse {
  organization: { id: string; name: string; slug: string; planTier: string };
  kpis: {
    activeProjects: number;
    monitoredContracts: number;
    verifiedContracts: number;
    proxyContracts: number;
    totalScans: number;
    totalFindings: number;
    findingsBySeverity: {
      critical: number;
      high: number;
      medium: number;
      low: number;
      informational: number;
      verified: number;
      heuristic: number;
    };
    pendingReleases: number;
    onchainReleases: number;
    monitoringAlerts: number;
    unreadNotifications: number;
  };
  recentReleases: Array<{
    id: string;
    version: string;
    status: string;
    riskClassification: string;
    manifestHash: string;
    createdAt: string;
  }>;
  recentEvents: Array<{
    id: string;
    title: string;
    severity: string;
    isExpectedChange: boolean;
    txHash: string;
    detectedAt: string;
  }>;
}

export default function DashboardPage() {
  const { session } = useAuth();
  const orgId = session?.activeOrgId;

  const overviewQuery = useQuery({
    queryKey: ['overview', orgId],
    queryFn: () => apiRequest<OverviewResponse>(`/organizations/${orgId}`),
    enabled: Boolean(orgId),
  });

  const kpis = overviewQuery.data?.kpis;
  const chartData = kpis
    ? [
        { name: 'Critical', count: kpis.findingsBySeverity.critical },
        { name: 'High', count: kpis.findingsBySeverity.high },
        { name: 'Medium', count: kpis.findingsBySeverity.medium },
        { name: 'Low', count: kpis.findingsBySeverity.low },
        { name: 'Info', count: kpis.findingsBySeverity.informational },
      ]
    : [];

  return (
    <AppShell>
      <PageHeader
        title="Release & Security Overview"
        description="Real-time posture across monitored smart contracts, static security scans, release approvals, and on-chain events."
      />

      {overviewQuery.isLoading && <LoadingState label="Loading workspace telemetry..." />}
      {overviewQuery.isError && (
        <ErrorBanner
          message={
            overviewQuery.error instanceof Error
              ? overviewQuery.error.message
              : 'Failed to load overview'
          }
        />
      )}

      {overviewQuery.data && kpis && (
        <div className="space-y-6">
          {/* KPI Grid */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
            <Card>
              <div className="flex items-center justify-between text-xs text-zinc-400">
                <span>Monitored Contracts</span>
                <FileCode2 className="h-4 w-4 text-emerald-400" />
              </div>
              <p className="mt-2 text-2xl font-semibold text-zinc-50">
                {kpis.monitoredContracts}
              </p>
              <p className="mt-1 text-[11px] text-zinc-500">
                {kpis.proxyContracts} upgradeable proxies
              </p>
            </Card>

            <Card>
              <div className="flex items-center justify-between text-xs text-zinc-400">
                <span>Active Projects</span>
                <FolderGit2 className="h-4 w-4 text-sky-400" />
              </div>
              <p className="mt-2 text-2xl font-semibold text-zinc-50">{kpis.activeProjects}</p>
              <p className="mt-1 text-[11px] text-zinc-500">Deterministic project IDs</p>
            </Card>

            <Card>
              <div className="flex items-center justify-between text-xs text-zinc-400">
                <span>Security Findings</span>
                <ShieldAlert className="h-4 w-4 text-amber-400" />
              </div>
              <p className="mt-2 text-2xl font-semibold text-zinc-50">{kpis.totalFindings}</p>
              <p className="mt-1 text-[11px] text-zinc-500">
                {kpis.findingsBySeverity.verified} verified · {kpis.findingsBySeverity.heuristic}{' '}
                heuristic
              </p>
            </Card>

            <Card>
              <div className="flex items-center justify-between text-xs text-zinc-400">
                <span>Pending Releases</span>
                <Rocket className="h-4 w-4 text-violet-400" />
              </div>
              <p className="mt-2 text-2xl font-semibold text-zinc-50">{kpis.pendingReleases}</p>
              <p className="mt-1 text-[11px] text-zinc-500">Awaiting review / approval</p>
            </Card>

            <Card>
              <div className="flex items-center justify-between text-xs text-zinc-400">
                <span>On-Chain Attested</span>
                <ShieldCheck className="h-4 w-4 text-emerald-400" />
              </div>
              <p className="mt-2 text-2xl font-semibold text-zinc-50">{kpis.onchainReleases}</p>
              <p className="mt-1 text-[11px] text-zinc-500">ReleaseRegistry verified</p>
            </Card>

            <Card>
              <div className="flex items-center justify-between text-xs text-zinc-400">
                <span>Monitoring Alerts</span>
                <Activity className="h-4 w-4 text-rose-400" />
              </div>
              <p className="mt-2 text-2xl font-semibold text-zinc-50">
                {kpis.monitoringAlerts}
              </p>
              <p className="mt-1 text-[11px] text-zinc-500">
                {kpis.unreadNotifications} unread notifications
              </p>
            </Card>
          </div>

          {/* Charts + Activity */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <Card>
              <div className="mb-4 flex items-center justify-between">
                <div>
                  <h2 className="text-sm font-semibold text-zinc-100">
                    Security Findings by Severity
                  </h2>
                  <p className="text-xs text-zinc-500">
                    Aggregated across {kpis.totalScans} executed static analysis scans
                  </p>
                </div>
                <Link href="/security" className="text-xs text-emerald-400 hover:underline">
                  View scans →
                </Link>
              </div>
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData}>
                    <XAxis dataKey="name" stroke="#71717a" fontSize={12} />
                    <YAxis stroke="#71717a" fontSize={12} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#18181d',
                        borderColor: '#27272a',
                        fontSize: 12,
                      }}
                    />
                    <Bar dataKey="count" fill="#10b981" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Card>

            <Card>
              <div className="mb-4 flex items-center justify-between">
                <div>
                  <h2 className="text-sm font-semibold text-zinc-100">Recent Releases</h2>
                  <p className="text-xs text-zinc-500">
                    Manifest hashes & storage-layout risk classifications
                  </p>
                </div>
                <Link href="/releases" className="text-xs text-emerald-400 hover:underline">
                  Manage releases →
                </Link>
              </div>

              {overviewQuery.data.recentReleases.length === 0 ? (
                <EmptyState
                  title="No releases created yet"
                  description="Create your first contract release manifest to inspect storage layout diffs and approvals."
                />
              ) : (
                <div className="space-y-2.5">
                  {overviewQuery.data.recentReleases.map((rel) => (
                    <div
                      key={rel.id}
                      className="flex items-center justify-between rounded-md border border-zinc-800/80 bg-[#0d0d11] px-3 py-2.5"
                    >
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs font-semibold text-zinc-100">
                            v{rel.version}
                          </span>
                          <Badge
                            tone={
                              rel.status === 'registered_onchain' || rel.status === 'approved'
                                ? 'emerald'
                                : rel.status === 'rejected'
                                  ? 'rose'
                                  : 'amber'
                            }
                          >
                            {rel.status}
                          </Badge>
                        </div>
                        <p className="mt-1 font-mono text-[11px] text-zinc-500">
                          Manifest: {truncateHash(rel.manifestHash)}
                        </p>
                      </div>
                      <Badge
                        tone={
                          rel.riskClassification === 'potentially_dangerous'
                            ? 'rose'
                            : rel.riskClassification === 'review_required'
                              ? 'amber'
                              : 'emerald'
                        }
                      >
                        {rel.riskClassification}
                      </Badge>
                    </div>
                  ))}
                </div>
              )}
            </Card>
          </div>

          {/* Monitoring Events */}
          <Card>
            <div className="mb-4 flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold text-zinc-100">
                  Recent On-Chain Monitoring Activity
                </h2>
                <p className="text-xs text-zinc-500">
                  Correlates proxy upgrades and role mutations against approved releases
                </p>
              </div>
              <Link href="/monitoring" className="text-xs text-emerald-400 hover:underline">
                Open monitor →
              </Link>
            </div>
            {overviewQuery.data.recentEvents.length === 0 ? (
              <EmptyState
                title="No monitoring events recorded"
                description="Configure a monitoring rule or run an RPC poll to track proxy upgrades and privileged transactions."
              />
            ) : (
              <div className="space-y-2">
                {overviewQuery.data.recentEvents.map((ev) => (
                  <div
                    key={ev.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-zinc-800/80 bg-[#0d0d11] px-3 py-2.5"
                  >
                    <div>
                      <p className="text-xs font-medium text-zinc-200">{ev.title}</p>
                      <p className="mt-0.5 font-mono text-[11px] text-zinc-500">
                        tx: {truncateHash(ev.txHash)}
                      </p>
                    </div>
                    <Badge tone={ev.isExpectedChange ? 'emerald' : 'rose'}>
                      {ev.isExpectedChange ? 'Expected Upgrade' : `Alert · ${ev.severity}`}
                    </Badge>
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>
      )}
    </AppShell>
  );
}
