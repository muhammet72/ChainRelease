'use client';

import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { KeyRound, Plus, RefreshCw, Trash2 } from 'lucide-react';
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
} from '@/components/ui';
import { apiRequest } from '@/lib/api';

interface ApiKeyRow {
  id: string;
  name: string;
  keyPrefix: string;
  scopes: string[];
  expiresAt?: string | null;
  revokedAt: string | null;
  lastUsedAt: string | null;
  createdAt: string;
}

const API_SCOPE_DEFINITIONS = [
  { scope: 'read', description: 'Read projects, contracts, scans, releases, and audit logs' },
  { scope: 'write', description: 'Create or update projects, contracts, and integrations' },
  { scope: 'scan', description: 'Trigger static security scans and compiler analysis' },
  { scope: 'release', description: 'Create, submit, approve, and register releases on-chain' },
  { scope: 'monitor', description: 'Manage monitoring rules and trigger RPC log polling' },
] as const;

export default function ApiKeysPage() {
  const { session } = useAuth();
  const orgId = session?.activeOrgId;
  const queryClient = useQueryClient();

  const [name, setName] = useState('');
  const [selectedScopes, setSelectedScopes] = useState<string[]>([
    'read',
    'write',
    'scan',
    'release',
  ]);
  const [expiresInDays, setExpiresInDays] = useState<string>('90');
  const [revealedSecret, setRevealedSecret] = useState<string | null>(null);

  const toggleScope = (scope: string) => {
    setSelectedScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    );
  };

  const keysQuery = useQuery({
    queryKey: ['api-keys', orgId],
    queryFn: () => apiRequest<ApiKeyRow[]>(`/organizations/${orgId}/api-keys`),
    enabled: Boolean(orgId),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      apiRequest<ApiKeyRow & { secretKey: string }>(`/organizations/${orgId}/api-keys`, {
        method: 'POST',
        body: {
          name: name.trim(),
          scopes: selectedScopes,
          ...(expiresInDays ? { expiresInDays: Number(expiresInDays) } : {}),
        },
      }),
    onSuccess: (created) => {
      setRevealedSecret(created.secretKey);
      setName('');
      queryClient.invalidateQueries({ queryKey: ['api-keys', orgId] });
    },
  });

  const rotateMutation = useMutation({
    mutationFn: (keyId: string) =>
      apiRequest<ApiKeyRow & { secretKey: string }>(
        `/organizations/${orgId}/api-keys/${keyId}/rotate`,
        { method: 'POST' },
      ),
    onSuccess: (rotated) => {
      setRevealedSecret(rotated.secretKey);
      queryClient.invalidateQueries({ queryKey: ['api-keys', orgId] });
    },
  });

  const revokeMutation = useMutation({
    mutationFn: (keyId: string) =>
      apiRequest(`/organizations/${orgId}/api-keys/${keyId}`, { method: 'DELETE' }),
    onSuccess: () => {
      setRevealedSecret(null);
      queryClient.invalidateQueries({ queryKey: ['api-keys', orgId] });
    },
  });

  return (
    <AppShell>
      <PageHeader
        title="Developer API Keys"
        description="Issue SHA-256 hashed API keys (X-API-Key) for GitHub Actions CI/CD and the ChainRelease SDK."
      />

      <Card className="mb-6 space-y-4">
        <h2 className="text-sm font-semibold text-zinc-100">Issue New API Key</h2>
        <div className="flex flex-wrap gap-3">
          <Input
            className="max-w-sm"
            placeholder="e.g. GitHub Actions Mainnet Deploy"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <Select
            aria-label="Key Expiration"
            className="w-44"
            value={expiresInDays}
            onChange={(e) => setExpiresInDays(e.target.value)}
          >
            <option value="30">Expires in 30 days</option>
            <option value="90">Expires in 90 days</option>
            <option value="365">Expires in 365 days</option>
            <option value="">No expiration</option>
          </Select>
          <Button
            disabled={name.trim().length < 2 || selectedScopes.length === 0}
            loading={createMutation.isPending}
            onClick={() => createMutation.mutate()}
          >
            <Plus className="h-4 w-4" />
            Generate API Key
          </Button>
        </div>

        <div className="grid grid-cols-1 gap-2 rounded-md border border-zinc-800 bg-[#09090b] p-3 sm:grid-cols-2 lg:grid-cols-3">
          {API_SCOPE_DEFINITIONS.map((item) => {
            const checked = selectedScopes.includes(item.scope);
            return (
              <label
                key={item.scope}
                className="flex cursor-pointer items-start gap-2 rounded p-1.5 hover:bg-zinc-900"
              >
                <input
                  type="checkbox"
                  checked={checked}
                  onChange={() => toggleScope(item.scope)}
                  className="mt-0.5 h-3.5 w-3.5 rounded border-zinc-700 bg-zinc-900 accent-emerald-500"
                />
                <span className="text-xs">
                  <strong className="font-mono text-zinc-200">{item.scope}</strong>
                  <span className="block text-[11px] text-zinc-500">{item.description}</span>
                </span>
              </label>
            );
          })}
        </div>

        {createMutation.isError && (
          <ErrorBanner
            message={
              createMutation.error instanceof Error
                ? createMutation.error.message
                : 'Failed to create API key'
            }
          />
        )}

        {(rotateMutation.isError || revokeMutation.isError) && (
          <ErrorBanner
            message={
              rotateMutation.error instanceof Error
                ? rotateMutation.error.message
                : revokeMutation.error instanceof Error
                  ? revokeMutation.error.message
                  : 'API key operation failed'
            }
          />
        )}

        {revealedSecret && (
          <div className="rounded-md border border-emerald-500/40 bg-emerald-500/10 p-3.5 text-xs">
            <p className="font-semibold text-emerald-300">
              Copy your API key now — it is stored as a SHA-256 hash and will not be shown again:
            </p>
            <code className="mt-2 block break-all rounded bg-[#09090b] p-2 font-mono text-emerald-200">
              {revealedSecret}
            </code>
          </div>
        )}
      </Card>

      {keysQuery.isLoading && <LoadingState label="Loading API keys..." />}

      {keysQuery.data && keysQuery.data.length === 0 && (
        <EmptyState
          title="No API keys issued"
          description="Generate an API key above to authenticate CI/CD runners and SDK clients."
        />
      )}

      {keysQuery.data && keysQuery.data.length > 0 && (
        <div className="space-y-3">
          {keysQuery.data.map((k) => (
            <Card key={k.id}>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                  <KeyRound className="h-4 w-4 text-emerald-400" />
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold text-zinc-100">{k.name}</span>
                      <Badge tone={k.revokedAt ? 'rose' : 'emerald'}>
                        {k.revokedAt ? 'Revoked' : 'Active'}
                      </Badge>
                    </div>
                    <p className="mt-0.5 font-mono text-xs text-zinc-500">
                      Prefix: {k.keyPrefix}... · Scopes: {k.scopes.join(', ')}
                      {k.expiresAt
                        ? ` · Expires: ${new Date(k.expiresAt).toLocaleDateString()}`
                        : ' · Never expires'}
                    </p>
                  </div>
                </div>
                {!k.revokedAt && (
                  <div className="flex gap-2">
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => rotateMutation.mutate(k.id)}
                    >
                      <RefreshCw className="h-3.5 w-3.5" />
                      Rotate
                    </Button>
                    <Button
                      size="sm"
                      variant="danger"
                      onClick={() => revokeMutation.mutate(k.id)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      Revoke
                    </Button>
                  </div>
                )}
              </div>
            </Card>
          ))}
        </div>
      )}
    </AppShell>
  );
}
