'use client';

import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Check, ExternalLink, Plus, Rocket, ShieldAlert, ShieldCheck, XCircle } from 'lucide-react';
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
import {
  downloadReleaseJson,
  downloadReleaseMarkdown,
  downloadReleasePdf,
} from '@/lib/export-report';

interface ReleaseRow {
  id: string;
  contractId: string;
  contractVersionId: string;
  version: string;
  status: string;
  requiredApprovals: number;
  manifestHash: string;
  riskClassification: string;
  onchainTxHash: string | null;
  onchainBlockNumber: number | null;
  onchainReleaseKey?: string | null;
  onchainRegistryAddress?: string | null;
  comparisonReport: {
    baselineVersion: string | null;
    targetVersion: string;
    bytecodeChanged: boolean;
    executableBytecodeChanged: boolean;
    bytecodeSizeDeltaBytes: number;
    storageLayoutChanged: boolean;
    storageChanges: Array<{
      slot: string;
      offset: number;
      changeType: string;
      classification: string;
      reason: string;
    }>;
    roleChanges: Array<{
      signature: string;
      changeType: string;
      classification: string;
      reason: string;
    }>;
    overallRisk: string;
    summary: string;
  };
  manifest: Record<string, unknown>;
}

interface VerifyOnchainResponse {
  verified: boolean;
  revoked: boolean;
  releaseKey: string | null;
  manifestHash: string;
  source: string;
  isSimulated: boolean;
  verificationStatus: string;
  error?: string;
}

export default function ReleasesPage() {
  const { session } = useAuth();
  const orgId = session?.activeOrgId;
  const queryClient = useQueryClient();

  const [showCreate, setShowCreate] = useState(false);
  const [selectedReleaseId, setSelectedReleaseId] = useState<string | null>(null);
  const [simulateLocal, setSimulateLocal] = useState(false);
  const [verifyResults, setVerifyResults] = useState<Record<string, VerifyOnchainResponse>>({});
  const [formState, setFormState] = useState({
    contractId: '',
    contractVersionId: '',
    previousReleaseId: '',
    version: '1.1.0',
    notes: '',
  });

  const contractsQuery = useQuery({
    queryKey: ['contracts', orgId],
    queryFn: () =>
      apiRequest<Array<{ id: string; name: string; chainId: number }>>(
        `/organizations/${orgId}/contracts`,
      ),
    enabled: Boolean(orgId),
  });

  const chainsQuery = useQuery({
    queryKey: ['chains'],
    queryFn: () =>
      apiRequest<Array<{ chainId: number; name: string; explorerUrl?: string | null }>>('/chains'),
  });

  const activeContractForForm = formState.contractId || contractsQuery.data?.[0]?.id || '';
  const contractDetailQuery = useQuery({
    queryKey: ['contract-detail', orgId, activeContractForForm],
    queryFn: () =>
      apiRequest<{ versions: Array<{ id: string; version: string }> }>(
        `/organizations/${orgId}/contracts/${activeContractForForm}`,
      ),
    enabled: Boolean(orgId && activeContractForForm),
  });

  const releasesQuery = useQuery({
    queryKey: ['releases', orgId],
    queryFn: () => apiRequest<ReleaseRow[]>(`/organizations/${orgId}/releases`),
    enabled: Boolean(orgId),
  });

  const activeReleaseId = selectedReleaseId ?? releasesQuery.data?.[0]?.id ?? null;
  const activeRelease = releasesQuery.data?.find((r) => r.id === activeReleaseId) ?? null;

  const createMutation = useMutation({
    mutationFn: () => {
      const targetVersionId =
        formState.contractVersionId || contractDetailQuery.data?.versions?.[0]?.id;
      return apiRequest<ReleaseRow>(`/organizations/${orgId}/releases`, {
        method: 'POST',
        body: {
          contractId: activeContractForForm,
          contractVersionId: targetVersionId,
          ...(formState.previousReleaseId ? { previousReleaseId: formState.previousReleaseId } : {}),
          version: formState.version,
          notes: formState.notes || undefined,
        },
      });
    },
    onSuccess: (created) => {
      queryClient.invalidateQueries({ queryKey: ['releases', orgId] });
      queryClient.invalidateQueries({ queryKey: ['overview', orgId] });
      setSelectedReleaseId(created.id);
      setShowCreate(false);
    },
  });

  const [reportMarkdown, setReportMarkdown] = useState<string | null>(null);

  const reportMutation = useMutation({
    mutationFn: (releaseId: string) =>
      apiRequest<{ markdown: string }>(`/organizations/${orgId}/releases/${releaseId}/report`),
    onSuccess: (data) => setReportMarkdown(data.markdown),
  });

  const actionMutation = useMutation({
    mutationFn: (payload: { releaseId: string; endpoint: string; body?: unknown }) =>
      apiRequest(`/organizations/${orgId}/releases/${payload.releaseId}/${payload.endpoint}`, {
        method: 'POST',
        body: payload.body ?? {},
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['releases', orgId] });
      queryClient.invalidateQueries({ queryKey: ['overview', orgId] });
      queryClient.invalidateQueries({ queryKey: ['notifications', orgId] });
    },
  });

  const verifyMutation = useMutation({
    mutationFn: (releaseId: string) =>
      apiRequest<VerifyOnchainResponse>(
        `/organizations/${orgId}/releases/${releaseId}/verify-onchain`,
      ),
    onSuccess: (data, releaseId) => {
      setVerifyResults((prev) => ({ ...prev, [releaseId]: data }));
    },
  });

  const activeVerification = activeRelease ? verifyResults[activeRelease.id] : undefined;
  const activeContract = activeRelease
    ? contractsQuery.data?.find((c) => c.id === activeRelease.contractId)
    : undefined;
  const activeChain = activeContract
    ? chainsQuery.data?.find((ch) => ch.chainId === activeContract.chainId)
    : undefined;
  const txExplorerUrl =
    activeRelease?.onchainTxHash && activeChain?.explorerUrl
      ? `${activeChain.explorerUrl.replace(/\/$/, '')}/tx/${activeRelease.onchainTxHash}`
      : null;

  const isReleaseSimulated =
    activeVerification?.isSimulated ||
    activeRelease?.onchainRegistryAddress === '0x0000000000000000000000000000000000000000';

  const statusTone = (status: string) => {
    if (status === 'registered_onchain' || status === 'approved') return 'emerald' as const;
    if (status === 'rejected') return 'rose' as const;
    if (status === 'pending_approval') return 'amber' as const;
    return 'neutral' as const;
  };

  const riskTone = (risk: string) =>
    risk === 'potentially_dangerous'
      ? 'rose'
      : risk === 'review_required'
        ? 'amber'
        : 'emerald';

  return (
    <AppShell>
      <PageHeader
        title="Releases & Version Comparison"
        description="Inspect bytecode diffs, storage layout compatibility, privileged role changes, reviewer approvals, and on-chain registration."
        actions={
          <Button onClick={() => setShowCreate((v) => !v)}>
            <Plus className="h-4 w-4" />
            Create Release
          </Button>
        }
      />

      {showCreate && (
        <Card className="mb-6 space-y-4">
          <h2 className="text-sm font-semibold text-zinc-100">Create Release Manifest</h2>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Contract</label>
              <Select
                value={activeContractForForm}
                onChange={(e) =>
                  setFormState({
                    ...formState,
                    contractId: e.target.value,
                    contractVersionId: '',
                    previousReleaseId: '',
                  })
                }
              >
                {(contractsQuery.data ?? []).map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name}
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Target Version</label>
              <Select
                value={
                  formState.contractVersionId || contractDetailQuery.data?.versions?.[0]?.id || ''
                }
                disabled={contractDetailQuery.isLoading}
                onChange={(e) => setFormState({ ...formState, contractVersionId: e.target.value })}
              >
                {contractDetailQuery.isLoading && (
                  <option value="">Loading versions...</option>
                )}
                {!contractDetailQuery.isLoading &&
                  (contractDetailQuery.data?.versions ?? []).length === 0 && (
                    <option value="">No compiled versions available</option>
                  )}
                {(contractDetailQuery.data?.versions ?? []).map((v) => (
                  <option key={v.id} value={v.id}>
                    v{v.version}
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Release Tag</label>
              <Input
                value={formState.version}
                onChange={(e) => setFormState({ ...formState, version: e.target.value })}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Baseline Release (Optional)</label>
              <Select
                value={formState.previousReleaseId}
                onChange={(e) => setFormState({ ...formState, previousReleaseId: e.target.value })}
              >
                <option value="">Auto (Latest prior release)</option>
                {(releasesQuery.data ?? [])
                  .filter((r) => !activeContractForForm || r.contractId === activeContractForForm)
                  .map((r) => (
                    <option key={r.id} value={r.id}>
                      v{r.version}
                    </option>
                  ))}
              </Select>
            </div>
          </div>

          {createMutation.isError && (
            <ErrorBanner
              message={
                createMutation.error instanceof Error
                  ? createMutation.error.message
                  : 'Failed to create release'
              }
            />
          )}

          <div className="flex gap-2">
            <Button
              onClick={() => createMutation.mutate()}
              loading={createMutation.isPending}
              disabled={
                contractDetailQuery.isLoading ||
                !(formState.contractVersionId || contractDetailQuery.data?.versions?.[0]?.id)
              }
            >
              Generate Manifest & Compare
            </Button>
            <Button variant="ghost" onClick={() => setShowCreate(false)}>
              Cancel
            </Button>
          </div>
        </Card>
      )}

      {releasesQuery.isLoading && <LoadingState label="Loading releases..." />}

      {releasesQuery.data && releasesQuery.data.length === 0 && (
        <EmptyState
          title="No releases packaged yet"
          description="Create a release from any compiled contract version to compare bytecode and storage layout compatibility."
        />
      )}

      {releasesQuery.data && releasesQuery.data.length > 0 && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <div className="space-y-3">
            {releasesQuery.data.map((rel) => (
              <button
                key={rel.id}
                onClick={() => {
                  setSelectedReleaseId(rel.id);
                  setReportMarkdown(null);
                }}
                className={`w-full rounded-lg border p-4 text-left transition-colors ${
                  activeReleaseId === rel.id
                    ? 'border-emerald-500/50 bg-[#141818]'
                    : 'border-zinc-800 bg-[#111115] hover:border-zinc-700'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-sm font-semibold text-zinc-100">
                    {rel.version.startsWith('v') ? rel.version : `v${rel.version}`}
                  </span>
                  <Badge tone={riskTone(rel.riskClassification)}>{rel.riskClassification}</Badge>
                </div>
                <div className="mt-2 flex items-center justify-between">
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
                  <span className="font-mono text-[11px] text-zinc-500">
                    {truncateHash(rel.manifestHash)}
                  </span>
                </div>
              </button>
            ))}
          </div>

          <div className="lg:col-span-2">
            {activeRelease && (
              <Card className="space-y-5">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-zinc-800 pb-4">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Rocket className="h-4 w-4 text-emerald-400" />
                      <h2 className="font-mono text-base font-semibold text-zinc-50">
                        Release {activeRelease.version.startsWith('v') ? activeRelease.version : `v${activeRelease.version}`}
                      </h2>
                      <Badge tone={statusTone(activeRelease.status)}>{activeRelease.status}</Badge>
                      <Badge tone={riskTone(activeRelease.riskClassification)}>
                        {activeRelease.riskClassification}
                      </Badge>
                      {activeRelease.onchainTxHash && (
                        <Badge tone={isReleaseSimulated ? 'amber' : 'emerald'}>
                          {isReleaseSimulated ? 'SIMULATED / MOCKED' : 'ON-CHAIN'}
                        </Badge>
                      )}
                    </div>
                    <p className="mt-1 font-mono text-xs text-zinc-400">
                      Manifest Hash: {activeRelease.manifestHash}
                    </p>
                    {activeRelease.onchainTxHash && (
                      <div className="mt-1.5 flex flex-wrap items-center gap-3 font-mono text-xs">
                        <span className={isReleaseSimulated ? 'text-amber-400' : 'text-emerald-400'}>
                          {isReleaseSimulated ? 'Simulated Attestation Tx: ' : 'On-Chain Attestation Tx: '}
                          {truncateHash(activeRelease.onchainTxHash, 14, 10)}
                        </span>
                        {activeRelease.onchainBlockNumber !== null && (
                          <span className="text-zinc-500">
                            Block #{activeRelease.onchainBlockNumber}
                          </span>
                        )}
                        {txExplorerUrl && !isReleaseSimulated && (
                          <a
                            href={txExplorerUrl}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 text-sky-400 hover:text-sky-300"
                          >
                            Explorer
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="flex flex-wrap gap-2">
                    <Button
                      size="sm"
                      variant="secondary"
                      loading={reportMutation.isPending}
                      onClick={() => reportMutation.mutate(activeRelease.id)}
                    >
                      Export Report
                    </Button>
                    {activeRelease.status === 'draft' && (
                      <Button
                        size="sm"
                        variant="secondary"
                        loading={actionMutation.isPending}
                        onClick={() =>
                          actionMutation.mutate({ releaseId: activeRelease.id, endpoint: 'submit' })
                        }
                      >
                        Submit for Approval
                      </Button>
                    )}
                    {activeRelease.status === 'pending_approval' && (
                      <>
                        <Button
                          size="sm"
                          loading={actionMutation.isPending}
                          onClick={() =>
                            actionMutation.mutate({
                              releaseId: activeRelease.id,
                              endpoint: 'approve',
                              body: { decision: 'approved', comment: 'Approved via dashboard' },
                            })
                          }
                        >
                          <Check className="h-3.5 w-3.5" />
                          Approve
                        </Button>
                        <Button
                          size="sm"
                          variant="danger"
                          loading={actionMutation.isPending}
                          onClick={() =>
                            actionMutation.mutate({
                              releaseId: activeRelease.id,
                              endpoint: 'approve',
                              body: { decision: 'rejected', comment: 'Rejected by reviewer' },
                            })
                          }
                        >
                          <XCircle className="h-3.5 w-3.5" />
                          Reject
                        </Button>
                      </>
                    )}
                    {activeRelease.status === 'approved' && (
                      <div className="flex flex-wrap items-center gap-2">
                        <label className="flex cursor-pointer items-center gap-1.5 text-xs text-zinc-400">
                          <input
                            type="checkbox"
                            checked={simulateLocal}
                            onChange={(e) => setSimulateLocal(e.target.checked)}
                            className="h-3.5 w-3.5 rounded border-zinc-700 bg-zinc-900 accent-amber-500"
                          />
                          Dev fallback if no registry
                        </label>
                        <Button
                          size="sm"
                          loading={actionMutation.isPending}
                          onClick={() =>
                            actionMutation.mutate({
                              releaseId: activeRelease.id,
                              endpoint: 'register-onchain',
                              body: { simulateLocalIfUnavailable: simulateLocal },
                            })
                          }
                        >
                          <ShieldCheck className="h-3.5 w-3.5" />
                          Register On-Chain
                        </Button>
                      </div>
                    )}
                    {(activeRelease.status === 'registered_onchain' ||
                      Boolean(activeRelease.onchainTxHash)) && (
                      <Button
                        size="sm"
                        variant="secondary"
                        loading={verifyMutation.isPending}
                        onClick={() => verifyMutation.mutate(activeRelease.id)}
                      >
                        <ShieldCheck className="h-3.5 w-3.5" />
                        Verify On-Chain
                      </Button>
                    )}
                  </div>
                </div>

                {activeVerification && (
                  <div
                    className={`rounded-md border p-3.5 text-xs ${
                      activeVerification.isSimulated
                        ? 'border-amber-500/30 bg-amber-500/10 text-amber-200'
                        : activeVerification.verified
                          ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
                          : 'border-rose-500/30 bg-rose-500/10 text-rose-200'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 font-semibold">
                        {activeVerification.isSimulated ? (
                          <ShieldAlert className="h-4 w-4 text-amber-400" />
                        ) : (
                          <ShieldCheck className="h-4 w-4" />
                        )}
                        <span>Verification Status: {activeVerification.verificationStatus}</span>
                      </div>
                      <Badge
                        tone={
                          activeVerification.isSimulated
                            ? 'amber'
                            : activeVerification.verified
                              ? 'emerald'
                              : 'rose'
                        }
                      >
                        {activeVerification.isSimulated ? 'SIMULATED / MOCKED' : activeVerification.source}
                      </Badge>
                    </div>
                    <div className="mt-2 grid grid-cols-1 gap-1 font-mono text-[11px] sm:grid-cols-2">
                      <div>Verified: {activeVerification.verified ? 'true' : 'false'}</div>
                      <div>Revoked: {activeVerification.revoked ? 'true' : 'false'}</div>
                      {activeVerification.releaseKey && (
                        <div className="sm:col-span-2 truncate">
                          Release Key: {activeVerification.releaseKey}
                        </div>
                      )}
                      {activeVerification.error && (
                        <div className="sm:col-span-2 text-rose-300">
                          RPC Error: {activeVerification.error}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {verifyMutation.isError && (
                  <ErrorBanner
                    message={
                      verifyMutation.error instanceof Error
                        ? verifyMutation.error.message
                        : 'On-chain verification failed'
                    }
                  />
                )}

                {reportMarkdown && (
                  <div className="rounded-md border border-zinc-800 bg-[#09090b] p-3">
                    <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-zinc-300">
                        Release Verification Report (Markdown)
                      </span>
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => downloadReleaseMarkdown(activeRelease.version, reportMarkdown)}
                        >
                          Download .md
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => downloadReleaseJson(activeRelease.version, activeRelease)}
                        >
                          Download .json
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => downloadReleasePdf(activeRelease.version, reportMarkdown)}
                        >
                          Download .pdf
                        </Button>
                        <button
                          className="text-xs text-zinc-500 hover:text-zinc-300"
                          onClick={() => setReportMarkdown(null)}
                        >
                          Close
                        </button>
                      </div>
                    </div>
                    <pre className="max-h-48 overflow-auto font-mono text-[11px] text-zinc-300">
                      {reportMarkdown}
                    </pre>
                  </div>
                )}

                {actionMutation.isError && (
                  <ErrorBanner
                    message={
                      actionMutation.error instanceof Error
                        ? actionMutation.error.message
                        : 'Action failed'
                    }
                  />
                )}

                {/* Version Comparison Summary */}
                <div className="rounded-md border border-zinc-800 bg-[#0d0d11] p-4">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                    Version Comparison Report (
                    {activeRelease.comparisonReport.baselineVersion
                      ? `v${activeRelease.comparisonReport.baselineVersion} → v${activeRelease.comparisonReport.targetVersion}`
                      : `Baseline v${activeRelease.comparisonReport.targetVersion}`}
                    )
                  </h3>
                  <p className="mt-2 text-xs text-zinc-200">
                    {activeRelease.comparisonReport.summary}
                  </p>
                  <div className="mt-3 flex flex-wrap gap-3 font-mono text-[11px] text-zinc-400">
                    <span>
                      Executable Bytecode:{' '}
                      {activeRelease.comparisonReport.executableBytecodeChanged
                        ? `Changed (${activeRelease.comparisonReport.bytecodeSizeDeltaBytes >= 0 ? '+' : ''}${activeRelease.comparisonReport.bytecodeSizeDeltaBytes} bytes)`
                        : 'Unchanged'}
                    </span>
                    <span>
                      Storage Layout:{' '}
                      {activeRelease.comparisonReport.storageLayoutChanged ? 'Modified' : 'Unchanged'}
                    </span>
                  </div>
                </div>

                {/* Storage Slot Diff Table */}
                <div>
                  <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-zinc-400">
                    Storage Layout Compatibility Diff
                  </h3>
                  {activeRelease.comparisonReport.storageChanges?.length === 0 ? (
                    <p className="text-xs text-zinc-500">No storage slot changes from baseline.</p>
                  ) : (
                    <div className="space-y-2">
                      {activeRelease.comparisonReport.storageChanges?.map((chg, idx) => (
                        <div
                          key={idx}
                          className="flex flex-wrap items-center justify-between gap-2 rounded border border-zinc-800 bg-[#0d0d11] px-3 py-2 text-xs"
                        >
                          <div>
                            <span className="font-mono text-zinc-300">
                              Slot {chg.slot} (offset {chg.offset}) · {chg.changeType}
                            </span>
                            <p className="mt-0.5 text-[11px] text-zinc-400">{chg.reason}</p>
                          </div>
                          <Badge
                            tone={chg.classification === 'potentially_dangerous' ? 'rose' : 'emerald'}
                          >
                            {chg.classification}
                          </Badge>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Release Approvals */}
                <div>
                  <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-zinc-400">
                    Release Approvals (
                    {
                      (
                        ((activeRelease.manifest?.approvals as Array<{
                          reviewerEmail: string;
                          decision: string;
                          decidedAt: string;
                        }>) ?? [])
                      ).filter((a) => a.decision === 'approved').length
                    }
                    /{activeRelease.requiredApprovals} required)
                  </h3>
                  {((activeRelease.manifest?.approvals as Array<{
                    reviewerEmail: string;
                    decision: string;
                    decidedAt: string;
                  }>) ?? []).length === 0 ? (
                    <p className="text-xs text-zinc-500">No reviewer decisions recorded yet.</p>
                  ) : (
                    <div className="space-y-1.5">
                      {((activeRelease.manifest?.approvals as Array<{
                        reviewerEmail: string;
                        decision: string;
                        decidedAt: string;
                      }>) ?? []).map((ap, idx) => (
                        <div
                          key={idx}
                          className="flex flex-wrap items-center justify-between gap-2 rounded border border-zinc-800 bg-[#0d0d11] px-3 py-2 text-xs"
                        >
                          <span className="font-mono text-zinc-200">{ap.reviewerEmail}</span>
                          <div className="flex items-center gap-2">
                            <Badge tone={ap.decision === 'approved' ? 'emerald' : 'rose'}>
                              {ap.decision}
                            </Badge>
                            <span className="font-mono text-[11px] text-zinc-500">
                              {new Date(ap.decidedAt).toLocaleString()}
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Privileged Role Diff */}
                {activeRelease.comparisonReport.roleChanges?.length > 0 && (
                  <div>
                    <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-zinc-400">
                      Privileged Role & Access-Control Changes
                    </h3>
                    <div className="space-y-2">
                      {activeRelease.comparisonReport.roleChanges.map((rc, idx) => (
                        <div
                          key={idx}
                          className="flex flex-wrap items-center justify-between gap-2 rounded border border-zinc-800 bg-[#0d0d11] px-3 py-2 text-xs"
                        >
                          <div>
                            <span className="font-mono text-zinc-200">{rc.signature}</span>
                            <p className="mt-0.5 text-[11px] text-zinc-400">{rc.reason}</p>
                          </div>
                          <Badge
                            tone={rc.classification === 'potentially_dangerous' ? 'rose' : 'emerald'}
                          >
                            {rc.classification}
                          </Badge>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </Card>
            )}
          </div>
        </div>
      )}
    </AppShell>
  );
}
