'use client';

import React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Bell, CheckCheck } from 'lucide-react';
import { AppShell } from '@/components/app-shell';
import { useAuth } from '@/components/providers';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  LoadingState,
  PageHeader,
} from '@/components/ui';
import { apiRequest } from '@/lib/api';

interface NotificationRow {
  id: string;
  severity: string;
  title: string;
  message: string;
  resourceType: string | null;
  isRead: boolean;
  createdAt: string;
}

export default function NotificationsPage() {
  const { session } = useAuth();
  const orgId = session?.activeOrgId;
  const queryClient = useQueryClient();

  const notifsQuery = useQuery({
    queryKey: ['notifications', orgId],
    queryFn: () =>
      apiRequest<NotificationRow[]>(`/organizations/${orgId}/notifications`),
    enabled: Boolean(orgId),
  });

  const markReadMutation = useMutation({
    mutationFn: (id: string) =>
      apiRequest(`/organizations/${orgId}/notifications/${id}/read`, { method: 'PATCH' }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['notifications', orgId] }),
  });

  const markAllMutation = useMutation({
    mutationFn: () =>
      apiRequest(`/organizations/${orgId}/notifications/read-all`, { method: 'POST' }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['notifications', orgId] }),
  });

  return (
    <AppShell>
      <PageHeader
        title="Notification Center"
        description="Real-time alerts from security scans, release approval gates, and on-chain monitoring rules."
        actions={
          <Button
            variant="secondary"
            loading={markAllMutation.isPending}
            onClick={() => markAllMutation.mutate()}
          >
            <CheckCheck className="h-4 w-4" />
            Mark All Read
          </Button>
        }
      />

      {notifsQuery.isLoading && <LoadingState label="Loading notifications..." />}

      {notifsQuery.data && notifsQuery.data.length === 0 && (
        <EmptyState
          title="All caught up"
          description="Security scan alerts, release reviews, and monitoring triggers will appear here."
        />
      )}

      {notifsQuery.data && notifsQuery.data.length > 0 && (
        <div className="space-y-3">
          {notifsQuery.data.map((n) => (
            <Card
              key={n.id}
              className={n.isRead ? 'opacity-70' : 'border-emerald-500/30 bg-[#131716]'}
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="flex items-start gap-2.5">
                  <Bell className="mt-0.5 h-4 w-4 text-emerald-400" />
                  <div>
                    <div className="flex items-center gap-2">
                      <h3 className="text-sm font-semibold text-zinc-100">{n.title}</h3>
                      <Badge
                        tone={
                          n.severity === 'critical' || n.severity === 'high'
                            ? 'rose'
                            : n.severity === 'medium'
                              ? 'amber'
                              : 'blue'
                        }
                      >
                        {n.severity}
                      </Badge>
                    </div>
                    <p className="mt-1 text-xs text-zinc-400">{n.message}</p>
                  </div>
                </div>
                {!n.isRead && (
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => markReadMutation.mutate(n.id)}
                  >
                    Mark Read
                  </Button>
                )}
              </div>
            </Card>
          ))}
        </div>
      )}
    </AppShell>
  );
}
