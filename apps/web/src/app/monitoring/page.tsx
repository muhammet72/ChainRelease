'use client';

import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, Plus, Power, Radio, ShieldCheck } from 'lucide-react';
import { AppShell } from '@/components/app-shell';
import { useAuth } from '@/components/providers';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  Input,
  LoadingState,
  PageHeader,
  Select,
  truncateHash,
} from '@/components/ui';
import { apiRequest } from '@/lib/api';

interface MonitoringEventRow {
  id: string;
  contractId: string;
  chainId: number;
  eventType: string;
  severity: string;
  isExpectedChange: boolean;
  title: string;
  description: string;
  txHash: string;
  blockNumber: number;
  actorAddress: string | null;
  detectedAt: string;
}

interface MonitoringRuleRow {
  id: string;
  contractId: string;
  ruleType: string;
  name: string;
  isEnabled: boolean;
  lastCheckedBlock: number | null;
  createdAt: string;
}

interface PollResultSummary {
  polledContracts: number;
  deduplicatedCount: number;
  events: MonitoringEventRow[];
  pollResults?: Array<{
    contractId: string;
    scannedFromBlock?: number;
    scannedToBlock?: number;
    error?: string;
  }>;
}

interface MonitoringHistoryRule {
  ruleId: string;
  contractId: string;
  chainId: number;
  ruleType: string;
  name: string;
  isEnabled: boolean;
  lastCheckedBlock: number;
  lastBlockHash: string | null;
  lastPolledAt: string | null;
  lastError: string | null;
  consecutiveFailures: number;
  reorgCount: number;
}

const RULE_TYPES = [
  { value: 'proxy_upgrade', label: 'Proxy Upgrade (Upgraded)' },
  { value: 'ownership_transfer', label: 'Ownership Transfer' },
  { value: 'role_change', label: 'AccessControl Role Change' },
  { value: 'privileged_tx', label: 'Privileged Transaction' },
  { value: 'failed_tx', label: 'Failed Transaction' },
  { value: 'contract_event', label: 'Custom Contract Event' },
] as const;

export default function MonitoringPage() {
  const { session } = useAuth();
  const orgId = session?.activeOrgId;
  const queryClient = useQueryClient();

  const [ruleContractId, setRuleContractId] = useState('');
  const [ruleType, setRuleType] = useState<string>('proxy_upgrade');
  const [ruleName, setRuleName] = useState('');
  const [lastPollSummary, setLastPollSummary] = useState<PollResultSummary | null>(null);

  const chainsQuery = useQuery({
    queryKey: ['chains'],
    queryFn: () =>
      apiRequest<Array<{ chainId: number; name: string; isTestnet: boolean }>>('/chains'),
  });

  const contractsQuery = useQuery({
    queryKey: ['contracts', orgId],
    queryFn: () =>
      apiRequest<Array<{ id: string; name: string }>>(`/organizations/${orgId}/contracts`),
    enabled: Boolean(orgId),
  });

  const rulesQuery = useQuery({
    queryKey: ['monitoring-rules', orgId],
    queryFn: () =>
      apiRequest<MonitoringRuleRow[]>(`/organizations/${orgId}/monitoring/rules`),
    enabled: Boolean(orgId),
  });

  const eventsQuery = useQuery({
    queryKey: ['monitoring-events', orgId],
    queryFn: () =>
      apiRequest<MonitoringEventRow[]>(`/organizations/${orgId}/monitoring/events`),
    enabled: Boolean(orgId),
  });

  const historyQuery = useQuery({
    queryKey: ['monitoring-history', orgId],
    queryFn: () =>
      apiRequest<{ rules: MonitoringHistoryRule[]; recentEvents: MonitoringEventRow[] }>(
        `/organizations/${orgId}/monitoring/history`,
      ),
    enabled: Boolean(orgId),
  });

  const pollMutation = useMutation({
    mutationFn: () =>
      apiRequest<PollResultSummary>(`/organizations/${orgId}/monitoring/poll`, {
        method: 'POST',
        body: {},
      }),
    onSuccess: (data) => {
      setLastPollSummary(data);
      queryClient.invalidateQueries({ queryKey: ['monitoring-events', orgId] });
      queryClient.invalidateQueries({ queryKey: ['monitoring-rules', orgId] });
      queryClient.invalidateQueries({ queryKey: ['notifications', orgId] });
      queryClient.invalidateQueries({ queryKey: ['overview', orgId] });
    },
  });

  const createRuleMutation = useMutation({
    mutationFn: () => {
      const targetId = ruleContractId || contractsQuery.data?.[0]?.id;
      return apiRequest<MonitoringRuleRow>(`/organizations/${orgId}/monitoring/rules`, {
        method: 'POST',
        body: {
          contractId: targetId,
          ruleType,
          name: ruleName.trim(),
          isEnabled: true,
        },
      });
    },
    onSuccess: () => {
      setRuleName('');
      queryClient.invalidateQueries({ queryKey: ['monitoring-rules', orgId] });
    },
  });

  const toggleRuleMutation = useMutation({
    mutationFn: ({ ruleId, isEnabled }: { ruleId: string; isEnabled: boolean }) =>
      apiRequest<MonitoringRuleRow>(`/organizations/${orgId}/monitoring/rules/${ruleId}`, {
        method: 'PATCH',
        body: { isEnabled },
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['monitoring-rules', orgId] });
    },
  });

  return (
    <AppShell>
      <PageHeader
        title="Blockchain Monitoring"
        description="Track EVM proxy upgrades, ownership transfers, and privileged role changes with release-manifest correlation."
        actions={
          <Button
            variant="secondary"
            loading={pollMutation.isPending}
            onClick={() => pollMutation.mutate()}
          >
            <Radio className="h-4 w-4 text-emerald-400" />
            Poll Configured RPCs
          </Button>
        }
      />

      {/* Supported Chains */}
      <div className="mb-6 flex flex-wrap gap-2">
        {(chainsQuery.data ?? []).map((c) => (
          <Badge key={c.chainId} tone="blue">
            {c.name} ({c.chainId})
          </Badge>
        ))}
      </div>

      {pollMutation.isError && (
        <div className="mb-4">
          <ErrorBanner
            message={
              pollMutation.error instanceof Error
                ? pollMutation.error.message
                : 'RPC monitoring poll failed'
            }
          />
        </div>
      )}

      {lastPollSummary && (
        <Card className="mb-6 border-emerald-500/30">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-zinc-100">Latest RPC Poll Summary</h2>
            <div className="flex items-center gap-2 font-mono text-xs text-zinc-400">
              <span>Contracts Polled: {lastPollSummary.polledContracts}</span>
              <span>·</span>
              <span>New Events: {lastPollSummary.events.length}</span>
              <span>·</span>
              <span>Deduplicated: {lastPollSummary.deduplicatedCount}</span>
            </div>
          </div>
          {lastPollSummary.pollResults?.some((r) => r.error) && (
            <div className="mt-2 space-y-1 text-xs text-amber-300">
              {lastPollSummary.pollResults
                .filter((r) => r.error)
                .map((r) => (
                  <div key={r.contractId} className="font-mono">
                    Contract {r.contractId.slice(0, 8)}: {r.error}
                  </div>
                ))}
            </div>
          )}
        </Card>
      )}

      {/* Monitoring Rules Management */}
      <Card className="mb-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100">Monitoring Rules</h2>
            <p className="text-xs text-zinc-400">
              Configure real EVM event watchers (`Upgraded`, `OwnershipTransferred`, `RoleGranted`,
              `RoleRevoked`). Rule deletion and rule renaming require backend endpoints not yet
              exposed.
            </p>
          </div>
        </div>

        {contractsQuery.data && contractsQuery.data.length > 0 ? (
          <div className="flex flex-wrap items-center gap-3">
            <Select
              className="w-48"
              value={ruleContractId || contractsQuery.data[0].id}
              onChange={(e) => setRuleContractId(e.target.value)}
            >
              {contractsQuery.data.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </Select>
            <Select
              className="w-56"
              value={ruleType}
              onChange={(e) => setRuleType(e.target.value)}
            >
              {RULE_TYPES.map((rt) => (
                <option key={rt.value} value={rt.value}>
                  {rt.label}
                </option>
              ))}
            </Select>
            <Input
              className="min-w-[220px] flex-1"
              value={ruleName}
              onChange={(e) => setRuleName(e.target.value)}
              placeholder="Rule name (e.g. Watch Vault Upgrades)"
            />
            <Button
              loading={createRuleMutation.isPending}
              disabled={ruleName.trim().length < 2}
              onClick={() => createRuleMutation.mutate()}
            >
              <Plus className="h-4 w-4" />
              Add Rule
            </Button>
          </div>
        ) : (
          <p className="text-xs text-zinc-500">
            Register a contract first to attach monitoring rules.
          </p>
        )}

        {createRuleMutation.isError && (
          <ErrorBanner
            message={
              createRuleMutation.error instanceof Error
                ? createRuleMutation.error.message
                : 'Failed to create monitoring rule'
            }
          />
        )}

        {toggleRuleMutation.isError && (
          <ErrorBanner
            message={
              toggleRuleMutation.error instanceof Error
                ? toggleRuleMutation.error.message
                : 'Failed to update rule status'
            }
          />
        )}

        {rulesQuery.isLoading && <LoadingState label="Loading monitoring rules..." />}

        {rulesQuery.data && rulesQuery.data.length === 0 && (
          <p className="text-xs text-zinc-500">No monitoring rules configured yet.</p>
        )}

        {rulesQuery.data && rulesQuery.data.length > 0 && (
          <div className="space-y-2 border-t border-zinc-800 pt-3">
            {rulesQuery.data.map((rule) => {
              const contractName =
                contractsQuery.data?.find((c) => c.id === rule.contractId)?.name ??
                rule.contractId.slice(0, 8);
              return (
                <div
                  key={rule.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-zinc-800 bg-[#09090b] px-3 py-2"
                >
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-medium text-zinc-100">{rule.name}</span>
                      <Badge tone="blue">{rule.ruleType}</Badge>
                      <Badge tone={rule.isEnabled ? 'emerald' : 'neutral'}>
                        {rule.isEnabled ? 'Enabled' : 'Disabled'}
                      </Badge>
                    </div>
                    <p className="mt-1 font-mono text-[11px] text-zinc-500">
                      Contract: {contractName}
                      {rule.lastCheckedBlock !== null
                        ? ` · Last checked block #${rule.lastCheckedBlock}`
                        : ' · Not polled yet'}
                      {(() => {
                        const hist = historyQuery.data?.rules?.find((h) => h.ruleId === rule.id);
                        if (!hist) return '';
                        const parts: string[] = [];
                        if (hist.lastBlockHash) parts.push(`hash ${truncateHash(hist.lastBlockHash, 8, 6)}`);
                        if (hist.reorgCount > 0) parts.push(`reorgs: ${hist.reorgCount}`);
                        if (hist.consecutiveFailures > 0) parts.push(`failures: ${hist.consecutiveFailures}`);
                        return parts.length > 0 ? ` · ${parts.join(' · ')}` : '';
                      })()}
                    </p>
                    {(() => {
                      const hist = historyQuery.data?.rules?.find((h) => h.ruleId === rule.id);
                      return hist?.lastError ? (
                        <p className="mt-0.5 font-mono text-[11px] text-amber-400">
                          Last RPC error: {hist.lastError}
                        </p>
                      ) : null;
                    })()}
                  </div>
                  <Button
                    size="sm"
                    variant="secondary"
                    loading={toggleRuleMutation.isPending}
                    onClick={() =>
                      toggleRuleMutation.mutate({
                        ruleId: rule.id,
                        isEnabled: !rule.isEnabled,
                      })
                    }
                  >
                    <Power className="h-3.5 w-3.5" />
                    {rule.isEnabled ? 'Disable' : 'Enable'}
                  </Button>
                </div>
              );
            })}
          </div>
        )}
      </Card>

      {eventsQuery.isLoading && <LoadingState label="Loading monitoring events..." />}

      {eventsQuery.data && eventsQuery.data.length === 0 && (
        <EmptyState
          title="No on-chain monitoring events recorded yet"
          description="Enable monitoring rules above and poll your configured RPC endpoints."
        />
      )}

      {eventsQuery.data && eventsQuery.data.length > 0 && (
        <div className="space-y-3">
          {eventsQuery.data.map((ev) => (
            <Card key={ev.id}>
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="flex items-start gap-2.5">
                  {ev.isExpectedChange ? (
                    <ShieldCheck className="mt-0.5 h-4 w-4 text-emerald-400" />
                  ) : (
                    <AlertTriangle className="mt-0.5 h-4 w-4 text-rose-400" />
                  )}
                  <div>
                    <h3 className="text-sm font-semibold text-zinc-100">{ev.title}</h3>
                    <p className="mt-1 text-xs text-zinc-400">{ev.description}</p>
                    <div className="mt-2 flex flex-wrap gap-3 font-mono text-[11px] text-zinc-500">
                      <span>Chain {ev.chainId}</span>
                      <span>Block #{ev.blockNumber}</span>
                      <span>Tx {truncateHash(ev.txHash, 12, 8)}</span>
                      {ev.actorAddress && <span>Actor {truncateHash(ev.actorAddress)}</span>}
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Badge tone="neutral">{ev.eventType}</Badge>
                  <Badge tone={ev.isExpectedChange ? 'emerald' : 'rose'}>
                    {ev.isExpectedChange ? 'Expected Change' : `CRITICAL · ${ev.severity}`}
                  </Badge>
                </div>
              </div>
            </Card>
          ))}
        </div>
      )}
    </AppShell>
  );
}
