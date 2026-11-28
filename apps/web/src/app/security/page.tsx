'use client';

import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertCircle, ShieldAlert, ShieldCheck } from 'lucide-react';
import { AppShell } from '@/components/app-shell';
import { useAuth } from '@/components/providers';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  LoadingState,
  PageHeader,
  Select,
} from '@/components/ui';
import { apiRequest } from '@/lib/api';

interface ScanSummary {
  id: string;
  contractId: string;
  status: string;
  toolsUsed: string[];
  summary: Record<string, number>;
  disclaimer: string;
  createdAt: string;
}

interface ScanDetail extends ScanSummary {
  findings: Array<{
    id: string;
    findingCode: string;
    title: string;
    severity: string;
    confidence: string;
    verificationTier: 'verified' | 'heuristic';
    category: string;
    description: string;
    affectedContract: string;
    affectedFunction: string | null;
    lineStart: number | null;
    lineEnd: number | null;
    evidence: string;
    remediation: string;
    analysisTool: string;
  }>;
}

export default function SecurityPage() {
  const { session } = useAuth();
  const orgId = session?.activeOrgId;
  const queryClient = useQueryClient();

  const [selectedContractId, setSelectedContractId] = useState<string>('');
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [tierFilter, setTierFilter] = useState<'all' | 'verified' | 'heuristic'>('all');

  const contractsQuery = useQuery({
    queryKey: ['contracts', orgId],
    queryFn: () => apiRequest<Array<{ id: string; name: string }>>(`/organizations/${orgId}/contracts`),
    enabled: Boolean(orgId),
  });

  const scansQuery = useQuery({
    queryKey: ['scans', orgId],
    queryFn: () => apiRequest<ScanSummary[]>(`/organizations/${orgId}/scans`),
    enabled: Boolean(orgId),
    refetchInterval: 2500,
  });

  const activeScanId = selectedScanId ?? scansQuery.data?.[0]?.id ?? null;

  const scanDetailQuery = useQuery({
    queryKey: ['scan-detail', orgId, activeScanId],
    queryFn: () => apiRequest<ScanDetail>(`/organizations/${orgId}/scans/${activeScanId}`),
    enabled: Boolean(orgId && activeScanId),
    refetchInterval: (q) => (q.state.data?.status === 'completed' ? false : 1500),
  });

  const triggerMutation = useMutation({
    mutationFn: () => {
      const targetId = selectedContractId || contractsQuery.data?.[0]?.id;
      return apiRequest<ScanSummary>(`/organizations/${orgId}/contracts/${targetId}/scans`, {
        method: 'POST',
        body: {},
      });
    },
    onSuccess: (created) => {
      setSelectedScanId(created.id);
      queryClient.invalidateQueries({ queryKey: ['scans', orgId] });
    },
  });

  const findings = (scanDetailQuery.data?.findings ?? []).filter((f) =>
    tierFilter === 'all' ? true : f.verificationTier === tierFilter,
  );

  const severityTone = (sev: string) =>
    sev === 'critical' || sev === 'high'
      ? 'rose'
      : sev === 'medium'
        ? 'amber'
        : 'neutral';

  return (
    <AppShell>
      <PageHeader
        title="Security Analysis"
        description="Asynchronous static & AST security pipeline distinguishing verified findings from heuristic warnings."
        actions={
          <div className="flex items-center gap-2">
            <Select
              className="w-48"
              value={selectedContractId || contractsQuery.data?.[0]?.id || ''}
              onChange={(e) => setSelectedContractId(e.target.value)}
            >
              {(contractsQuery.data ?? []).map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </Select>
            <Button
              disabled={!contractsQuery.data?.length}
              loading={triggerMutation.isPending}
              onClick={() => triggerMutation.mutate()}
            >
              <ShieldAlert className="h-4 w-4" />
              Run Scan
            </Button>
          </div>
        }
      />

      {scansQuery.isLoading && <LoadingState label="Loading security scan history..." />}
      {scansQuery.isError && (
        <div className="mb-4">
          <ErrorBanner
            message={
              scansQuery.error instanceof Error
                ? scansQuery.error.message
                : 'Failed to load security scans'
            }
          />
        </div>
      )}
      {triggerMutation.isError && (
        <div className="mb-4">
          <ErrorBanner
            message={
              triggerMutation.error instanceof Error
                ? triggerMutation.error.message
                : 'Failed to trigger security scan'
            }
          />
        </div>
      )}

      {scansQuery.data && scansQuery.data.length === 0 && (
        <EmptyState
          title="No security scans executed yet"
          description="Select a registered contract and trigger a static analysis scan."
        />
      )}

      {scansQuery.data && scansQuery.data.length > 0 && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <div className="space-y-2.5">
            {scansQuery.data.map((scan) => (
              <button
                key={scan.id}
                onClick={() => setSelectedScanId(scan.id)}
                className={`w-full rounded-lg border p-3.5 text-left transition-colors ${
                  activeScanId === scan.id
                    ? 'border-emerald-500/50 bg-[#141818]'
                    : 'border-zinc-800 bg-[#111115] hover:border-zinc-700'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs text-zinc-200">
                    Scan {scan.id.slice(0, 8)}
                  </span>
                  <Badge
                    tone={
                      scan.status === 'completed'
                        ? 'emerald'
                        : scan.status === 'failed'
                          ? 'rose'
                          : 'amber'
                    }
                  >
                    {scan.status}
                  </Badge>
                </div>
                <div className="mt-2 flex gap-2 text-[11px] text-zinc-400">
                  <span>Total: {scan.summary?.total ?? 0}</span>
                  <span>· Verified: {scan.summary?.verifiedCount ?? 0}</span>
                  <span>· Heuristic: {scan.summary?.heuristicCount ?? 0}</span>
                </div>
              </button>
            ))}
          </div>

          <div className="space-y-4 lg:col-span-2">
            {scanDetailQuery.data && (
              <>
                <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/30 bg-amber-500/5 p-3.5 text-xs text-amber-200">
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                  <span>{scanDetailQuery.data.disclaimer}</span>
                </div>

                <Card>
                  <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h2 className="text-sm font-semibold text-zinc-100">
                        Findings ({findings.length})
                      </h2>
                      <p className="text-xs text-zinc-500">
                        Tools: {(scanDetailQuery.data.toolsUsed ?? []).join(', ')}
                      </p>
                    </div>
                    <div className="flex gap-1.5">
                      {(['all', 'verified', 'heuristic'] as const).map((tier) => (
                        <Button
                          key={tier}
                          size="sm"
                          variant={tierFilter === tier ? 'primary' : 'secondary'}
                          onClick={() => setTierFilter(tier)}
                        >
                          {tier.charAt(0).toUpperCase() + tier.slice(1)}
                        </Button>
                      ))}
                    </div>
                  </div>

                  {findings.length === 0 ? (
                    <div className="flex items-center gap-2 rounded-md border border-zinc-800 bg-[#0d0d11] p-4 text-xs text-zinc-400">
                      <ShieldCheck className="h-4 w-4 text-emerald-400" />
                      No findings match the current filter. Remember: static analysis cannot prove
                      complete absence of vulnerabilities.
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {findings.map((f) => (
                        <div
                          key={f.id}
                          className="rounded-md border border-zinc-800 bg-[#0d0d11] p-4"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <Badge tone={severityTone(f.severity)}>{f.severity}</Badge>
                              <Badge
                                tone={f.verificationTier === 'verified' ? 'emerald' : 'amber'}
                              >
                                {f.verificationTier === 'verified'
                                  ? 'Verified Finding'
                                  : 'Heuristic Warning'}
                              </Badge>
                              <span className="font-mono text-[11px] text-zinc-500">
                                {f.findingCode}
                              </span>
                            </div>
                            <span className="font-mono text-[11px] text-zinc-500">
                              {f.analysisTool} · conf: {f.confidence}
                            </span>
                          </div>

                          <h3 className="mt-2.5 text-sm font-semibold text-zinc-100">{f.title}</h3>
                          <p className="mt-1 text-xs text-zinc-400">{f.description}</p>

                          <div className="mt-2 font-mono text-[11px] text-zinc-500">
                            {f.affectedContract}
                            {f.affectedFunction ? `.${f.affectedFunction}()` : ''}
                            {f.lineStart ? ` · lines ${f.lineStart}-${f.lineEnd ?? f.lineStart}` : ''}
                          </div>

                          <pre className="mt-2.5 overflow-x-auto rounded border border-zinc-800 bg-[#09090b] p-2.5 font-mono text-[11px] text-zinc-300">
                            {f.evidence}
                          </pre>

                          <div className="mt-2.5 rounded border border-emerald-500/20 bg-emerald-500/5 p-2.5 text-xs text-emerald-200">
                            <strong className="font-medium">Remediation: </strong>
                            {f.remediation}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </Card>
              </>
            )}
          </div>
        </div>
      )}
    </AppShell>
  );
}
