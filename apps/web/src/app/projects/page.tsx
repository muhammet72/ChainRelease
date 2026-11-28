'use client';

import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { FolderGit2, Pencil, Plus, Trash2 } from 'lucide-react';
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
  truncateHash,
} from '@/components/ui';
import { apiRequest } from '@/lib/api';

const projectFormSchema = z.object({
  name: z.string().min(2, 'Project name must be at least 2 characters'),
  description: z.string().optional(),
  repoUrl: z.string().url('Invalid repository URL').optional().or(z.literal('')),
  defaultChainId: z.coerce.number().int().positive().default(31337),
});

type ProjectFormValues = z.infer<typeof projectFormSchema>;

interface ProjectRow {
  id: string;
  name: string;
  slug: string;
  description: string | null;
  repoUrl: string | null;
  defaultChainId: number;
  onchainProjectId: string;
  createdAt: string;
}

export default function ProjectsPage() {
  const { session } = useAuth();
  const orgId = session?.activeOrgId;
  const queryClient = useQueryClient();
  const [showCreate, setShowCreate] = useState(false);
  const [editingProject, setEditingProject] = useState<ProjectRow | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [mutationError, setMutationError] = useState<string | null>(null);

  const projectsQuery = useQuery({
    queryKey: ['projects', orgId],
    queryFn: () => apiRequest<ProjectRow[]>(`/organizations/${orgId}/projects`),
    enabled: Boolean(orgId),
  });

  const {
    register,
    handleSubmit,
    reset,
    formState: { errors },
  } = useForm<ProjectFormValues>({
    resolver: zodResolver(projectFormSchema),
    defaultValues: { defaultChainId: 31337 },
  });

  const createMutation = useMutation({
    mutationFn: (values: ProjectFormValues) =>
      apiRequest<ProjectRow>(`/organizations/${orgId}/projects`, {
        method: 'POST',
        body: values,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['projects', orgId] });
      queryClient.invalidateQueries({ queryKey: ['overview', orgId] });
      reset();
      setShowCreate(false);
      setMutationError(null);
    },
    onError: (err) => {
      setMutationError(err instanceof Error ? err.message : 'Failed to create project');
    },
  });

  const editForm = useForm<ProjectFormValues>({
    resolver: zodResolver(projectFormSchema),
    defaultValues: { defaultChainId: 31337 },
  });

  const updateMutation = useMutation({
    mutationFn: ({ projectId, values }: { projectId: string; values: ProjectFormValues }) =>
      apiRequest<ProjectRow>(`/organizations/${orgId}/projects/${projectId}`, {
        method: 'PATCH',
        body: values,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['projects', orgId] });
      queryClient.invalidateQueries({ queryKey: ['overview', orgId] });
      setEditingProject(null);
      setMutationError(null);
    },
    onError: (err) => {
      setMutationError(err instanceof Error ? err.message : 'Failed to update project');
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (projectId: string) =>
      apiRequest<{ deleted: boolean }>(`/organizations/${orgId}/projects/${projectId}`, {
        method: 'DELETE',
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['projects', orgId] });
      queryClient.invalidateQueries({ queryKey: ['overview', orgId] });
      setConfirmDeleteId(null);
      setMutationError(null);
    },
    onError: (err) => {
      setMutationError(err instanceof Error ? err.message : 'Failed to delete project');
    },
  });

  const startEditing = (proj: ProjectRow) => {
    setMutationError(null);
    setConfirmDeleteId(null);
    setEditingProject(proj);
    editForm.reset({
      name: proj.name,
      description: proj.description ?? '',
      repoUrl: proj.repoUrl ?? '',
      defaultChainId: proj.defaultChainId,
    });
  };

  return (
    <AppShell>
      <PageHeader
        title="Projects"
        description="Manage blockchain projects and deterministic bytes32 on-chain project identifiers."
        actions={
          <Button onClick={() => setShowCreate((v) => !v)}>
            <Plus className="h-4 w-4" />
            New Project
          </Button>
        }
      />

      {showCreate && (
        <Card className="mb-6">
          <h2 className="mb-4 text-sm font-semibold text-zinc-100">Register Blockchain Project</h2>
          <form
            onSubmit={handleSubmit((vals) => createMutation.mutate(vals))}
            className="grid grid-cols-1 gap-4 sm:grid-cols-2"
          >
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Project Name</label>
              <Input placeholder="Liquidity Vault Protocol" {...register('name')} />
              {errors.name && (
                <p className="mt-1 text-xs text-rose-400">{errors.name.message}</p>
              )}
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Default Chain ID</label>
              <Input type="number" {...register('defaultChainId')} />
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">GitHub Repository URL</label>
              <Input placeholder="https://github.com/org/contracts" {...register('repoUrl')} />
              {errors.repoUrl && (
                <p className="mt-1 text-xs text-rose-400">{errors.repoUrl.message}</p>
              )}
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Description</label>
              <Input placeholder="Core treasury and governance smart contracts" {...register('description')} />
            </div>
            <div className="flex items-center gap-2 sm:col-span-2">
              <Button type="submit" loading={createMutation.isPending}>
                Create Project
              </Button>
              <Button type="button" variant="ghost" onClick={() => setShowCreate(false)}>
                Cancel
              </Button>
            </div>
          </form>
          {createMutation.isError && (
            <div className="mt-3">
              <ErrorBanner
                message={
                  createMutation.error instanceof Error
                    ? createMutation.error.message
                    : 'Failed to create project'
                }
              />
            </div>
          )}
        </Card>
      )}

      {mutationError && (
        <div className="mb-4">
          <ErrorBanner message={mutationError} />
        </div>
      )}

      {editingProject && (
        <Card className="mb-6 border-emerald-500/30">
          <h2 className="mb-4 text-sm font-semibold text-zinc-100">
            Edit Project: {editingProject.name}
          </h2>
          <form
            onSubmit={editForm.handleSubmit((vals) =>
              updateMutation.mutate({ projectId: editingProject.id, values: vals }),
            )}
            className="grid grid-cols-1 gap-4 sm:grid-cols-2"
          >
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Project Name</label>
              <Input {...editForm.register('name')} />
              {editForm.formState.errors.name && (
                <p className="mt-1 text-xs text-rose-400">
                  {editForm.formState.errors.name.message}
                </p>
              )}
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Default Chain ID</label>
              <Input type="number" {...editForm.register('defaultChainId')} />
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">GitHub Repository URL</label>
              <Input {...editForm.register('repoUrl')} />
              {editForm.formState.errors.repoUrl && (
                <p className="mt-1 text-xs text-rose-400">
                  {editForm.formState.errors.repoUrl.message}
                </p>
              )}
            </div>
            <div>
              <label className="mb-1 block text-xs text-zinc-400">Description</label>
              <Input {...editForm.register('description')} />
            </div>
            <div className="flex items-center gap-2 sm:col-span-2">
              <Button type="submit" loading={updateMutation.isPending}>
                Save Changes
              </Button>
              <Button type="button" variant="ghost" onClick={() => setEditingProject(null)}>
                Cancel
              </Button>
            </div>
          </form>
        </Card>
      )}

      {projectsQuery.isLoading && <LoadingState label="Loading projects..." />}
      {projectsQuery.isError && (
        <ErrorBanner
          message={
            projectsQuery.error instanceof Error
              ? projectsQuery.error.message
              : 'Failed to load projects'
          }
        />
      )}

      {projectsQuery.data && projectsQuery.data.length === 0 && (
        <EmptyState
          title="No projects registered"
          description="Create a project to start registering Solidity contracts, running security analysis, and tracking releases."
          action={
            <Button onClick={() => setShowCreate(true)}>
              <Plus className="h-4 w-4" />
              Create First Project
            </Button>
          }
        />
      )}

      {projectsQuery.data && projectsQuery.data.length > 0 && (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {projectsQuery.data.map((proj) => (
            <Card key={proj.id}>
              <div className="flex items-start justify-between">
                <div className="flex items-center gap-2.5">
                  <div className="rounded-md bg-zinc-800 p-2 text-emerald-400">
                    <FolderGit2 className="h-4 w-4" />
                  </div>
                  <div>
                    <h3 className="text-sm font-semibold text-zinc-100">{proj.name}</h3>
                    <p className="font-mono text-[11px] text-zinc-500">/{proj.slug}</p>
                  </div>
                </div>
                <Badge tone="blue">Chain {proj.defaultChainId}</Badge>
              </div>
              {proj.description && (
                <p className="mt-3 text-xs text-zinc-400">{proj.description}</p>
              )}
              <div className="mt-4 space-y-1 border-t border-zinc-800/80 pt-3 font-mono text-[11px] text-zinc-500">
                <div>On-chain ID: {truncateHash(proj.onchainProjectId, 14, 10)}</div>
                {proj.repoUrl && <div className="truncate">Repo: {proj.repoUrl}</div>}
              </div>
              <div className="mt-3 flex flex-wrap items-center justify-end gap-2 border-t border-zinc-800/80 pt-3">
                {confirmDeleteId === proj.id ? (
                  <div className="flex w-full items-center justify-between gap-2 rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2">
                    <span className="text-xs text-rose-200">
                      Delete <strong>{proj.name}</strong>? This cannot be undone.
                    </span>
                    <div className="flex items-center gap-1.5">
                      <Button
                        size="sm"
                        variant="danger"
                        loading={deleteMutation.isPending}
                        onClick={() => deleteMutation.mutate(proj.id)}
                      >
                        Confirm Delete
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => setConfirmDeleteId(null)}
                      >
                        Cancel
                      </Button>
                    </div>
                  </div>
                ) : (
                  <>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => startEditing(proj)}
                    >
                      <Pencil className="h-3.5 w-3.5" />
                      Edit
                    </Button>
                    <Button
                      size="sm"
                      variant="danger"
                      onClick={() => {
                        setMutationError(null);
                        setConfirmDeleteId(proj.id);
                      }}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      Delete
                    </Button>
                  </>
                )}
              </div>
            </Card>
          ))}
        </div>
      )}
    </AppShell>
  );
}
