'use client';

import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Copy, GitBranch, Plus } from 'lucide-react';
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

export default function IntegrationsPage() {
  const { session } = useAuth();
  const orgId = session?.activeOrgId;
  const queryClient = useQueryClient();

  const [type, setType] = useState<'github' | 'webhook' | 'slack'>('github');
  const [name, setName] = useState('Mainnet Contracts CI');
  const [target, setTarget] = useState('https://github.com/org/contracts');
  const [copied, setCopied] = useState(false);

  const integrationsQuery = useQuery({
    queryKey: ['integrations', orgId],
    queryFn: () =>
      apiRequest<Array<{ id: string; type: string; name: string; isActive: boolean; config: Record<string, unknown> }>>(
        `/organizations/${orgId}/integrations`,
      ),
    enabled: Boolean(orgId),
  });

  const workflowQuery = useQuery({
    queryKey: ['github-workflow', orgId],
    queryFn: () =>
      apiRequest<{ filename: string; yaml: string }>(
        `/organizations/${orgId}/integrations/github-workflow`,
      ),
    enabled: Boolean(orgId),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      apiRequest(`/organizations/${orgId}/integrations`, {
        method: 'POST',
        body: {
          type,
          name,
          config: type === 'github' ? { target } : { url: target },
        },
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['integrations', orgId] });
      setName('');
    },
  });

  return (
    <AppShell>
      <PageHeader
        title="Integrations & GitHub CI/CD"
        description="Connect GitHub Actions pipelines, webhooks, and Slack alert channels to your release lifecycle."
      />

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card className="space-y-4">
          <h2 className="text-sm font-semibold text-zinc-100">Add Integration</h2>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Select value={type} onChange={(e) => setType(e.target.value as 'github' | 'webhook' | 'slack')}>
              <option value="github">GitHub Actions</option>
              <option value="webhook">HTTPS Webhook</option>
              <option value="slack">Slack Channel</option>
            </Select>
            <Input
              placeholder="Integration Name"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <Input
            placeholder="Repository or Webhook URL"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
          />
          {createMutation.isError && (
            <ErrorBanner
              message={
                createMutation.error instanceof Error
                  ? createMutation.error.message
                  : 'Failed to save integration'
              }
            />
          )}
          <Button
            disabled={!name}
            loading={createMutation.isPending}
            onClick={() => createMutation.mutate()}
          >
            <Plus className="h-4 w-4" />
            Save Integration
          </Button>

          <div className="border-t border-zinc-800 pt-4">
            <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Configured Integrations
            </h3>
            {integrationsQuery.isLoading && <LoadingState label="Loading integrations..." />}
            {integrationsQuery.data && integrationsQuery.data.length === 0 && (
              <EmptyState
                title="No integrations configured"
                description="Add a GitHub repository or webhook endpoint to automate release checks."
              />
            )}
            <div className="space-y-2">
              {(integrationsQuery.data ?? []).map((item) => (
                <div
                  key={item.id}
                  className="flex items-center justify-between rounded border border-zinc-800 bg-[#0d0d11] px-3 py-2"
                >
                  <div className="flex items-center gap-2">
                    <GitBranch className="h-4 w-4 text-emerald-400" />
                    <span className="text-xs font-medium text-zinc-200">{item.name}</span>
                  </div>
                  <Badge tone="emerald">{item.type}</Badge>
                </div>
              ))}
            </div>
          </div>
        </Card>

        <Card className="space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">
                GitHub Actions CI/CD Gate Template
              </h2>
              <p className="text-xs text-zinc-500">.github/workflows/chainrelease.yml</p>
            </div>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                if (workflowQuery.data?.yaml) {
                  navigator.clipboard?.writeText(workflowQuery.data.yaml);
                  setCopied(true);
                  setTimeout(() => setCopied(false), 1500);
                }
              }}
            >
              <Copy className="h-3.5 w-3.5" />
              {copied ? 'Copied' : 'Copy YAML'}
            </Button>
          </div>
          <pre className="max-h-96 overflow-auto rounded-md border border-zinc-800 bg-[#09090b] p-3 font-mono text-[11px] text-zinc-300">
            {workflowQuery.data?.yaml ?? 'Generating workflow template...'}
          </pre>
        </Card>
      </div>
    </AppShell>
  );
}
