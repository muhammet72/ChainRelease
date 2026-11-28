'use client';

import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, FileCode2, Layers, Plus, ShieldAlert } from 'lucide-react';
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
  Textarea,
  truncateHash,
} from '@/components/ui';
import { apiRequest } from '@/lib/api';
import { SAMPLE_VAULT_V1, SAMPLE_VAULT_V2_COMPATIBLE } from '@/lib/sample-contracts';

interface ContractRow {
  id: string;
  projectId: string;
  chainId: number;
  name: string;
  address: string;
  isProxy: boolean;
  proxyType: string;
  implementationAddress: string | null;
  verificationStatus: string;
  currentVersionId: string | null;
}

interface ContractDetail extends ContractRow {
  versions: Array<{
    id: string;
    version: string;
    compilerVersion: string;
    compilerSettings?: {
      optimizer?: { enabled?: boolean; runs?: number };
      evmVersion?: string;
      viaIR?: boolean;
    };
    runtimeBytecodeHash: string;
    storageLayoutHash: string;
    storageLayout: { storage: Array<{ slot: string; label: string; type: string; offset: number }> };
    privilegedRoles: Array<{ functionName: string; signature: string; modifiers: string[] }>;
    gitCommitHash: string | null;
    createdAt: string;
  }>;
}

export default function ContractsPage() {
  const { session } = useAuth();
  const orgId = session?.activeOrgId;
  const queryClient = useQueryClient();

  const [showRegister, setShowRegister] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [showAddVersion, setShowAddVersion] = useState(false);
  const [uploadedZip, setUploadedZip] = useState<{ name: string; size: number; base64: string } | null>(null);
  const [fileUploadError, setFileUploadError] = useState<string | null>(null);

  const [formState, setFormState] = useState({
    projectId: '',
    chainId: 31337,
    name: 'VaultV1',
    address: '0x1000000000000000000000000000000000000001',
    version: '1.0.0',
    implementationAddress: '',
    sourceCode: SAMPLE_VAULT_V1,
  });

  const [newVersionState, setNewVersionState] = useState({
    version: '1.1.0',
    implementationAddress: '0x2000000000000000000000000000000000000002',
    gitCommitHash: 'd4e5f6a7',
    sourceCode: SAMPLE_VAULT_V2_COMPATIBLE,
  });

  const projectsQuery = useQuery({
    queryKey: ['projects', orgId],
    queryFn: () => apiRequest<Array<{ id: string; name: string }>>(`/organizations/${orgId}/projects`),
    enabled: Boolean(orgId),
  });

  const contractsQuery = useQuery({
    queryKey: ['contracts', orgId],
    queryFn: () => apiRequest<ContractRow[]>(`/organizations/${orgId}/contracts`),
    enabled: Boolean(orgId),
  });

  const activeContractId = selectedId ?? contractsQuery.data?.[0]?.id ?? null;
  const detailQuery = useQuery({
    queryKey: ['contract-detail', orgId, activeContractId],
    queryFn: () =>
      apiRequest<ContractDetail>(`/organizations/${orgId}/contracts/${activeContractId}`),
    enabled: Boolean(orgId && activeContractId),
  });

  const handleContractFileSelect = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setFileUploadError(null);
    const lower = file.name.toLowerCase();
    if (lower.endsWith('.sol')) {
      const text = await file.text();
      setUploadedZip(null);
      setFormState((prev) => ({
        ...prev,
        sourceCode: text,
      }));
      return;
    }
    if (lower.endsWith('.zip')) {
      if (file.size > 10 * 1024 * 1024) {
        setFileUploadError('ZIP archive exceeds 10 MB maximum limit.');
        return;
      }
      const buf = new Uint8Array(await file.arrayBuffer());
      let binary = '';
      for (let i = 0; i < buf.length; i += 0x8000) {
        binary += String.fromCharCode(...buf.subarray(i, i + 0x8000));
      }
      setUploadedZip({ name: file.name, size: file.size, base64: btoa(binary) });
      return;
    }
    setFileUploadError('Only .sol or .zip Solidity project files are supported.');
  };

  const registerMutation = useMutation({
    mutationFn: () =>
      apiRequest(`/organizations/${orgId}/contracts`, {
        method: 'POST',
        body: {
          projectId: formState.projectId || projectsQuery.data?.[0]?.id,
          chainId: Number(formState.chainId),
          name: formState.name,
          address: formState.address,
          version: formState.version,
          ...(uploadedZip
            ? { projectZipBase64: uploadedZip.base64 }
            : { sourceCode: formState.sourceCode }),
          ...(formState.implementationAddress
            ? { implementationAddress: formState.implementationAddress }
            : {}),
        },
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['contracts', orgId] });
      queryClient.invalidateQueries({ queryKey: ['overview', orgId] });
      setUploadedZip(null);
      setFileUploadError(null);
      setShowRegister(false);
    },
  });

  const addVersionMutation = useMutation({
    mutationFn: () =>
      apiRequest(`/organizations/${orgId}/contracts/${activeContractId}/versions`, {
        method: 'POST',
        body: {
          version: newVersionState.version,
          sourceCode: newVersionState.sourceCode,
          ...(newVersionState.implementationAddress.trim()
            ? { implementationAddress: newVersionState.implementationAddress.trim() }
            : {}),
          ...(newVersionState.gitCommitHash.trim()
            ? { gitCommitHash: newVersionState.gitCommitHash.trim() }
            : {}),
        },
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['contract-detail', orgId, activeContractId] });
      setShowAddVersion(false);
    },
  });

  const scanMutation = useMutation({
    mutationFn: (contractId: string) =>
      apiRequest(`/organizations/${orgId}/contracts/${contractId}/scans`, {
        method: 'POST',
        body: {},
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scans', orgId] });
    },
  });

  const verifyMutation = useMutation({
    mutationFn: async (contractId: string) => {
      const detail = detailQuery.data;
      const latestVer = detail?.versions?.[0];
      return apiRequest<{
        status: string;
        exactMatch: boolean;
        executableMatch: boolean;
        mismatches?: string[];
      }>(
        `/organizations/${orgId}/contracts/${contractId}/verify`,
        {
          method: 'POST',
          body: latestVer
            ? { versionId: latestVer.id, useRpc: true }
            : { useRpc: true },
        },
      );
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['contracts', orgId] });
      queryClient.invalidateQueries({ queryKey: ['contract-detail', orgId, activeContractId] });
    },
  });

  return (
    <AppShell>
      <PageHeader
        title="Contract Explorer"
        description="Register EVM smart contracts, compile via solc, inspect EIP-1967 proxy state, and track storage layouts."
        actions={
          <Button onClick={() => setShowRegister((v) => !v)}>
            <Plus className="h-4 w-4" />
            Register Contract
          </Button>
        }
      />

      {showRegister && (
        <Card className="mb-6 space-y-4">
          <h2 className="text-sm font-semibold text-zinc-100">
            Compile & Register Smart Contract
          </h2>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Project</label>
              <Select
                value={formState.projectId || projectsQuery.data?.[0]?.id || ''}
                onChange={(e) => setFormState({ ...formState, projectId: e.target.value })}
              >
                {(projectsQuery.data ?? []).map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Contract Name</label>
              <Input
                value={formState.name}
                onChange={(e) => setFormState({ ...formState, name: e.target.value })}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Version</label>
              <Input
                value={formState.version}
                onChange={(e) => setFormState({ ...formState, version: e.target.value })}
              />
            </div>
            <div className="sm:col-span-2">
              <label className="mb-1 block text-xs text-zinc-400">Contract Address</label>
              <Input
                value={formState.address}
                onChange={(e) => setFormState({ ...formState, address: e.target.value })}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Chain ID</label>
              <Input
                type="number"
                value={formState.chainId}
                onChange={(e) => setFormState({ ...formState, chainId: Number(e.target.value) })}
              />
            </div>
          </div>

          <div>
            <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
              <label className="block text-xs text-zinc-400">
                Solidity Source Code or Project Archive (`.sol` / `.zip`, compiled via solc)
              </label>
              <label className="inline-flex cursor-pointer items-center gap-1.5 rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-xs font-medium text-zinc-200 hover:border-zinc-500">
                <span>Upload .sol / .zip</span>
                <input
                  type="file"
                  accept=".sol,.zip"
                  className="hidden"
                  onChange={handleContractFileSelect}
                />
              </label>
            </div>
            {fileUploadError && <ErrorBanner message={fileUploadError} />}
            {uploadedZip ? (
              <div className="flex items-center justify-between rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2.5 text-xs text-emerald-200">
                <span className="font-mono">
                  ZIP archive ready: {uploadedZip.name} ({(uploadedZip.size / 1024).toFixed(1)} KB)
                </span>
                <button
                  type="button"
                  className="text-zinc-300 underline hover:text-white"
                  onClick={() => setUploadedZip(null)}
                >
                  Clear ZIP
                </button>
              </div>
            ) : (
              <Textarea
                rows={8}
                value={formState.sourceCode}
                onChange={(e) => setFormState({ ...formState, sourceCode: e.target.value })}
              />
            )}
          </div>

          {registerMutation.isError && (
            <ErrorBanner
              message={
                registerMutation.error instanceof Error
                  ? registerMutation.error.message
                  : 'Compilation failed'
              }
            />
          )}

          <div className="flex gap-2">
            <Button onClick={() => registerMutation.mutate()} loading={registerMutation.isPending}>
              Compile & Register
            </Button>
            <Button variant="ghost" onClick={() => setShowRegister(false)}>
              Cancel
            </Button>
          </div>
        </Card>
      )}

      {contractsQuery.isLoading && <LoadingState label="Loading registered contracts..." />}

      {contractsQuery.data && contractsQuery.data.length === 0 && (
        <EmptyState
          title="No smart contracts registered"
          description="Register a Solidity contract to extract bytecode hashes, storage layouts, and privileged roles."
        />
      )}

      {contractsQuery.data && contractsQuery.data.length > 0 && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <div className="space-y-3">
            {contractsQuery.data.map((c) => (
              <button
                key={c.id}
                onClick={() => {
                  setSelectedId(c.id);
                  verifyMutation.reset();
                  scanMutation.reset();
                }}
                className={`w-full rounded-lg border p-4 text-left transition-colors ${
                  activeContractId === c.id
                    ? 'border-emerald-500/50 bg-[#141818]'
                    : 'border-zinc-800 bg-[#111115] hover:border-zinc-700'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
                    <FileCode2 className="h-4 w-4 text-emerald-400" />
                    {c.name}
                  </span>
                  {c.isProxy && <Badge tone="violet">{c.proxyType}</Badge>}
                </div>
                <p className="mt-1.5 font-mono text-[11px] text-zinc-500">
                  {truncateHash(c.address, 12, 8)}
                </p>
                <div className="mt-2 flex items-center gap-2">
                  <Badge tone="blue">Chain {c.chainId}</Badge>
                  <Badge tone={c.verificationStatus === 'verified' ? 'emerald' : 'neutral'}>
                    {c.verificationStatus}
                  </Badge>
                </div>
              </button>
            ))}
          </div>

          <div className="lg:col-span-2">
            {detailQuery.data && (
              <Card className="space-y-5">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-zinc-800 pb-4">
                  <div>
                    <h2 className="text-base font-semibold text-zinc-50">
                      {detailQuery.data.name}
                    </h2>
                    <p className="mt-1 font-mono text-xs text-zinc-400">
                      {detailQuery.data.address}
                    </p>
                    {detailQuery.data.implementationAddress && (
                      <p className="mt-1 font-mono text-[11px] text-violet-400">
                        Implementation: {detailQuery.data.implementationAddress}
                      </p>
                    )}
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => setShowAddVersion((v) => !v)}
                    >
                      <Layers className="h-3.5 w-3.5" />
                      Add Version
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      loading={verifyMutation.isPending}
                      onClick={() => verifyMutation.mutate(detailQuery.data.id)}
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      Verify RPC Bytecode
                    </Button>
                    <Button
                      size="sm"
                      loading={scanMutation.isPending}
                      onClick={() => scanMutation.mutate(detailQuery.data.id)}
                    >
                      <ShieldAlert className="h-3.5 w-3.5" />
                      Run Security Scan
                    </Button>
                  </div>
                </div>

                {verifyMutation.isError && (
                  <ErrorBanner
                    message={
                      verifyMutation.error instanceof Error
                        ? verifyMutation.error.message
                        : 'Bytecode verification could not reach configured RPC'
                    }
                  />
                )}

                {verifyMutation.isSuccess && (
                  <div
                    className={`space-y-1.5 rounded-md border p-3 text-xs ${
                      verifyMutation.data.status === 'verified'
                        ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                        : 'border-amber-500/30 bg-amber-500/10 text-amber-200'
                    }`}
                  >
                    <div className="flex flex-wrap items-center gap-2 font-semibold">
                      <CheckCircle2 className="h-4 w-4" />
                      <span>Bytecode verification status: {verifyMutation.data.status}</span>
                      <span className="font-mono text-[11px] opacity-80">
                        (exact: {verifyMutation.data.exactMatch ? 'yes' : 'no'} · executable:{' '}
                        {verifyMutation.data.executableMatch ? 'yes' : 'no'})
                      </span>
                    </div>
                    {verifyMutation.data.mismatches && verifyMutation.data.mismatches.length > 0 && (
                      <ul className="list-disc pl-5 font-mono text-[11px] text-amber-200/90">
                        {verifyMutation.data.mismatches.map((m, idx) => (
                          <li key={idx}>{m}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}

                {scanMutation.isSuccess && (
                  <div className="flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-300">
                    <CheckCircle2 className="h-4 w-4" />
                    Security scan queued in background worker. Inspect findings under Security Analysis.
                  </div>
                )}

                {showAddVersion && (
                  <div className="space-y-3 rounded-md border border-zinc-800 bg-[#0d0d11] p-4">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
                      Register New Contract Version
                    </h3>
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                      <Input
                        placeholder="1.1.0"
                        value={newVersionState.version}
                        onChange={(e) =>
                          setNewVersionState({ ...newVersionState, version: e.target.value })
                        }
                      />
                      <Input
                        placeholder="Implementation Address"
                        value={newVersionState.implementationAddress}
                        onChange={(e) =>
                          setNewVersionState({
                            ...newVersionState,
                            implementationAddress: e.target.value,
                          })
                        }
                      />
                      <Input
                        placeholder="Git Commit Hash"
                        value={newVersionState.gitCommitHash}
                        onChange={(e) =>
                          setNewVersionState({ ...newVersionState, gitCommitHash: e.target.value })
                        }
                      />
                    </div>
                    <Textarea
                      rows={6}
                      value={newVersionState.sourceCode}
                      onChange={(e) =>
                        setNewVersionState({ ...newVersionState, sourceCode: e.target.value })
                      }
                    />
                    {addVersionMutation.isError && (
                      <ErrorBanner
                        message={
                          addVersionMutation.error instanceof Error
                            ? addVersionMutation.error.message
                            : 'Failed to add version'
                        }
                      />
                    )}
                    <div className="flex gap-2">
                      <Button
                        size="sm"
                        loading={addVersionMutation.isPending}
                        onClick={() => addVersionMutation.mutate()}
                      >
                        Compile & Save Version
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => setShowAddVersion(false)}
                      >
                        Cancel
                      </Button>
                    </div>
                  </div>
                )}

                <div>
                  <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-zinc-400">
                    Compiled Versions & Storage Layouts ({detailQuery.data.versions.length})
                  </h3>
                  <div className="space-y-3">
                    {detailQuery.data.versions.map((ver) => (
                      <div
                        key={ver.id}
                        className="rounded-md border border-zinc-800 bg-[#0d0d11] p-3.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-xs font-semibold text-emerald-400">
                              v{ver.version}
                            </span>
                            <Badge tone="neutral">solc {ver.compilerVersion}</Badge>
                            {ver.compilerSettings?.optimizer && (
                              <span className="font-mono text-[11px] text-zinc-500">
                                opt:{' '}
                                {ver.compilerSettings.optimizer.enabled
                                  ? `on (${ver.compilerSettings.optimizer.runs ?? 200} runs)`
                                  : 'off'}
                                {ver.compilerSettings.evmVersion
                                  ? ` · evm: ${ver.compilerSettings.evmVersion}`
                                  : ''}
                              </span>
                            )}
                          </div>
                          <span className="font-mono text-[11px] text-zinc-500">
                            Bytecode: {truncateHash(ver.runtimeBytecodeHash)} · Storage:{' '}
                            {truncateHash(ver.storageLayoutHash)}
                          </span>
                        </div>

                        {ver.storageLayout?.storage?.length > 0 && (
                          <div className="mt-3 overflow-x-auto">
                            <table className="w-full text-left font-mono text-[11px]">
                              <thead>
                                <tr className="border-b border-zinc-800 text-zinc-500">
                                  <th className="py-1 pr-3">Slot</th>
                                  <th className="py-1 pr-3">Offset</th>
                                  <th className="py-1 pr-3">Variable</th>
                                  <th className="py-1">Type</th>
                                </tr>
                              </thead>
                              <tbody>
                                {ver.storageLayout.storage.map((s, idx) => (
                                  <tr key={idx} className="border-b border-zinc-900 text-zinc-300">
                                    <td className="py-1 pr-3">{s.slot}</td>
                                    <td className="py-1 pr-3">{s.offset}</td>
                                    <td className="py-1 pr-3 text-emerald-300">{s.label}</td>
                                    <td className="py-1 text-zinc-400">{s.type}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        )}

                        {ver.privilegedRoles?.length > 0 && (
                          <div className="mt-3 flex flex-wrap gap-1.5">
                            {ver.privilegedRoles.map((r, idx) => (
                              <Badge key={idx} tone="amber">
                                {r.signature} [{r.modifiers.join(', ') || 'unprotected'}]
                              </Badge>
                            ))}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              </Card>
            )}
          </div>
        </div>
      )}
    </AppShell>
  );
}
