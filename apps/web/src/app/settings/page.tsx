'use client';

import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Building2, CreditCard, History, Shield, UserCog, Users } from 'lucide-react';
import { AppShell } from '@/components/app-shell';
import { useAuth } from '@/components/providers';
import {
  Badge,
  Button,
  Card,
  ErrorBanner,
  Input,
  LoadingState,
  PageHeader,
  Select,
} from '@/components/ui';
import { apiRequest } from '@/lib/api';

export default function SettingsPage() {
  const { session, setSession } = useAuth();
  const orgId = session?.activeOrgId;
  const queryClient = useQueryClient();

  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState('reviewer');
  const [fullNameInput, setFullNameInput] = useState<string | null>(null);
  const [newOrgName, setNewOrgName] = useState('');
  const [profileSaved, setProfileSaved] = useState(false);

  const meQuery = useQuery({
    queryKey: ['users-me'],
    queryFn: () =>
      apiRequest<{ id: string; email: string; fullName: string }>('/users/me'),
    enabled: Boolean(session),
  });

  const overviewQuery = useQuery({
    queryKey: ['overview', orgId],
    queryFn: () =>
      apiRequest<{
        organization: { id: string; name: string; slug: string; planTier: string };
        kpis: {
          activeProjects: number;
          monitoredContracts: number;
          totalScans: number;
        };
      }>(`/organizations/${orgId}`),
    enabled: Boolean(orgId),
  });

  const membersQuery = useQuery({
    queryKey: ['members', orgId],
    queryFn: () =>
      apiRequest<
        Array<{ id: string; email: string; fullName: string; role: string }>
      >(`/organizations/${orgId}/members`),
    enabled: Boolean(orgId),
  });

  const auditQuery = useQuery({
    queryKey: ['audit-logs', orgId],
    queryFn: () =>
      apiRequest<
        Array<{
          id: string;
          action: string;
          resourceType: string;
          resourceId: string | null;
          createdAt: string;
        }>
      >(`/organizations/${orgId}/audit-logs`),
    enabled: Boolean(orgId),
  });

  const inviteMutation = useMutation({
    mutationFn: () =>
      apiRequest(`/organizations/${orgId}/members`, {
        method: 'POST',
        body: { email: inviteEmail, role: inviteRole },
      }),
    onSuccess: () => {
      setInviteEmail('');
      queryClient.invalidateQueries({ queryKey: ['members', orgId] });
      queryClient.invalidateQueries({ queryKey: ['audit-logs', orgId] });
    },
  });

  const updateMemberRoleMutation = useMutation({
    mutationFn: ({ memberId, role }: { memberId: string; role: string }) =>
      apiRequest(`/organizations/${orgId}/members/${memberId}`, {
        method: 'PATCH',
        body: { role },
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['members', orgId] });
      queryClient.invalidateQueries({ queryKey: ['audit-logs', orgId] });
    },
  });

  const displayedFullName =
    fullNameInput ?? meQuery.data?.fullName ?? session?.user.fullName ?? '';

  const updateProfileMutation = useMutation({
    mutationFn: () =>
      apiRequest<{ id: string; email: string; fullName: string }>('/users/me', {
        method: 'PATCH',
        body: { fullName: displayedFullName.trim() },
      }),
    onSuccess: (updated) => {
      setProfileSaved(true);
      queryClient.invalidateQueries({ queryKey: ['users-me'] });
      queryClient.invalidateQueries({ queryKey: ['members', orgId] });
      if (session) {
        setSession({
          ...session,
          user: { ...session.user, fullName: updated.fullName },
        });
      }
    },
  });

  const createOrgMutation = useMutation({
    mutationFn: () =>
      apiRequest<{ id: string; name: string; slug: string; planTier: string }>('/organizations', {
        method: 'POST',
        body: { name: newOrgName.trim() },
      }),
    onSuccess: (createdOrg) => {
      setNewOrgName('');
      if (session) {
        setSession({
          ...session,
          activeOrgId: createdOrg.id,
        });
      }
      queryClient.invalidateQueries();
    },
  });

  return (
    <AppShell>
      <PageHeader
        title="Organization Settings & Governance"
        description="Manage team RBAC roles, review immutable organization audit logs, and inspect plan quotas."
      />

      <div className="space-y-6">
        {/* Profile & Organization Creation */}
        <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
          <Card className="space-y-3">
            <div className="flex items-center gap-2">
              <UserCog className="h-4 w-4 text-emerald-400" />
              <h2 className="text-sm font-semibold text-zinc-100">User Profile</h2>
            </div>
            <p className="font-mono text-xs text-zinc-500">
              {meQuery.data?.email ?? session?.user.email ?? '—'}
            </p>
            <div className="flex items-center gap-2">
              <Input
                value={displayedFullName}
                onChange={(e) => {
                  setProfileSaved(false);
                  setFullNameInput(e.target.value);
                }}
                placeholder="Full Name"
              />
              <Button
                loading={updateProfileMutation.isPending}
                disabled={displayedFullName.trim().length < 2}
                onClick={() => updateProfileMutation.mutate()}
              >
                Save Profile
              </Button>
            </div>
            {profileSaved && (
              <p className="text-xs text-emerald-400">Profile updated.</p>
            )}
            {updateProfileMutation.isError && (
              <ErrorBanner
                message={
                  updateProfileMutation.error instanceof Error
                    ? updateProfileMutation.error.message
                    : 'Failed to update profile'
                }
              />
            )}
          </Card>

          <Card className="space-y-3">
            <div className="flex items-center gap-2">
              <Building2 className="h-4 w-4 text-emerald-400" />
              <h2 className="text-sm font-semibold text-zinc-100">Create Organization</h2>
            </div>
            <p className="text-xs text-zinc-400">
              Create a new isolated workspace and switch active context immediately.
            </p>
            <div className="flex items-center gap-2">
              <Input
                value={newOrgName}
                onChange={(e) => setNewOrgName(e.target.value)}
                placeholder="Acme Security DAO"
              />
              <Button
                loading={createOrgMutation.isPending}
                disabled={newOrgName.trim().length < 2}
                onClick={() => createOrgMutation.mutate()}
              >
                Create Org
              </Button>
            </div>
            {createOrgMutation.isError && (
              <ErrorBanner
                message={
                  createOrgMutation.error instanceof Error
                    ? createOrgMutation.error.message
                    : 'Failed to create organization'
                }
              />
            )}
          </Card>
        </div>

        {/* Team Management */}
        <Card className="space-y-4">
          <div className="flex items-center gap-2">
            <Users className="h-4 w-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-zinc-100">Team Members & RBAC</h2>
          </div>

          <div className="flex flex-wrap gap-2">
            <Input
              className="max-w-xs"
              placeholder="Registered user email"
              value={inviteEmail}
              onChange={(e) => setInviteEmail(e.target.value)}
            />
            <Select
              className="w-40"
              value={inviteRole}
              onChange={(e) => setInviteRole(e.target.value)}
            >
              <option value="admin">admin</option>
              <option value="reviewer">reviewer</option>
              <option value="developer">developer</option>
              <option value="viewer">viewer</option>
            </Select>
            <Button
              disabled={!inviteEmail}
              loading={inviteMutation.isPending}
              onClick={() => inviteMutation.mutate()}
            >
              Add Member
            </Button>
          </div>

          {inviteMutation.isError && (
            <ErrorBanner
              message={
                inviteMutation.error instanceof Error
                  ? inviteMutation.error.message
                  : 'Failed to add member'
              }
            />
          )}

          {updateMemberRoleMutation.isError && (
            <ErrorBanner
              message={
                updateMemberRoleMutation.error instanceof Error
                  ? updateMemberRoleMutation.error.message
                  : 'Failed to update member role'
              }
            />
          )}

          {membersQuery.isLoading && <LoadingState label="Loading team members..." />}
          <div className="space-y-2">
            {(membersQuery.data ?? []).map((m) => (
              <div
                key={m.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-zinc-800 bg-[#0d0d11] px-3 py-2 text-xs"
              >
                <div>
                  <span className="font-medium text-zinc-100">{m.fullName}</span>
                  <span className="ml-2 font-mono text-zinc-500">{m.email}</span>
                </div>
                <div className="flex items-center gap-2">
                  <Badge tone="blue">{m.role}</Badge>
                  <Select
                    aria-label={`Role for ${m.email}`}
                    className="w-32 py-1 text-xs"
                    value={m.role}
                    disabled={updateMemberRoleMutation.isPending}
                    onChange={(e) =>
                      updateMemberRoleMutation.mutate({
                        memberId: m.id,
                        role: e.target.value,
                      })
                    }
                  >
                    <option value="owner">owner</option>
                    <option value="admin">admin</option>
                    <option value="reviewer">reviewer</option>
                    <option value="developer">developer</option>
                    <option value="viewer">viewer</option>
                  </Select>
                </div>
              </div>
            ))}
          </div>
        </Card>

        {/* Plan Tier & Quota Overview */}
        <Card className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <CreditCard className="mt-0.5 h-5 w-5 text-emerald-400" />
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">Plan Tier & Workspace Usage</h2>
              <p className="mt-1 text-xs text-zinc-400">
                Organization:{' '}
                <strong className="text-zinc-200">
                  {overviewQuery.data?.organization.name ?? 'Loading...'}
                </strong>{' '}
                · Plan Tier:{' '}
                <strong className="uppercase text-emerald-400">
                  {overviewQuery.data?.organization.planTier ?? '—'}
                </strong>
              </p>
              {overviewQuery.data && (
                <p className="mt-1 font-mono text-[11px] text-zinc-500">
                  Usage: {overviewQuery.data.kpis.activeProjects} projects ·{' '}
                  {overviewQuery.data.kpis.monitoredContracts} contracts ·{' '}
                  {overviewQuery.data.kpis.totalScans} security scans
                </p>
              )}
              <p className="mt-1.5 text-[11px] text-amber-400/90">
                Billing integration is not implemented yet. Subscription management and invoice
                checkout require a backend billing provider.
              </p>
            </div>
          </div>
          <Badge tone="amber">
            <Shield className="h-3 w-3" />
            Billing Not Configured
          </Badge>
        </Card>

        {/* Audit Logs */}
        <Card className="space-y-3">
          <div className="flex items-center gap-2">
            <History className="h-4 w-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-zinc-100">Immutable Audit Logs</h2>
          </div>

          {auditQuery.isLoading && <LoadingState label="Loading audit ledger..." />}
          <div className="max-h-80 space-y-1.5 overflow-y-auto">
            {(auditQuery.data ?? []).map((log) => (
              <div
                key={log.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-zinc-800/80 bg-[#0d0d11] px-3 py-2 font-mono text-[11px]"
              >
                <span className="text-emerald-400">{log.action}</span>
                <span className="text-zinc-400">
                  {log.resourceType} {log.resourceId ? `(${log.resourceId.slice(0, 8)})` : ''}
                </span>
                <span className="text-zinc-500">
                  {new Date(log.createdAt).toLocaleString()}
                </span>
              </div>
            ))}
          </div>
        </Card>
      </div>
    </AppShell>
  );
}
