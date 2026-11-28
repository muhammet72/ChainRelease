'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { Sparkles } from 'lucide-react';
import { apiRequest } from '@/lib/api';
import { ChainReleaseLogo } from '@/components/logo';
import {
  SAMPLE_VAULT_V1,
  SAMPLE_VAULT_V2_COMPATIBLE,
  SAMPLE_VULNERABLE_VAULT,
} from '@/lib/sample-contracts';
import { useAuth } from '@/components/providers';
import { Button, Card, ErrorBanner, Input } from '@/components/ui';

const loginFormSchema = z.object({
  email: z.string().email('Enter a valid email'),
  password: z.string().min(1, 'Password is required'),
});

type LoginFormValues = z.infer<typeof loginFormSchema>;

export default function LoginPage() {
  const router = useRouter();
  const { setSession } = useAuth();
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [bootstrapping, setBootstrapping] = useState(false);

  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<LoginFormValues>({
    resolver: zodResolver(loginFormSchema),
  });

  const onSubmit = async (values: LoginFormValues) => {
    setErrorMsg(null);
    try {
      const data = await apiRequest<{
        user: { id: string; email: string; fullName: string };
        organizations: Array<{ id: string }>;
        accessToken: string;
        refreshToken: string;
      }>('/auth/login', {
        method: 'POST',
        body: values,
      });

      setSession({
        accessToken: data.accessToken,
        refreshToken: data.refreshToken,
        activeOrgId: data.organizations[0]?.id ?? '',
        user: data.user,
      });
      router.push('/dashboard');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Login failed');
    }
  };

  const launchDemoWorkspace = async () => {
    setErrorMsg(null);
    setBootstrapping(true);
    try {
      const suffix = Math.random().toString(36).slice(2, 7);
      const reg = await apiRequest<{
        user: { id: string; email: string; fullName: string };
        organization: { id: string };
        accessToken: string;
        refreshToken: string;
      }>('/auth/register', {
        method: 'POST',
        body: {
          email: `lead-${suffix}@aegisdefi.io`,
          password: 'DemoPassword123!',
          fullName: 'Elena Vance (Protocol Security)',
          organizationName: `Aegis DeFi (${suffix})`,
        },
      });

      const token = reg.accessToken;
      const orgId = reg.organization.id;

      const proj = await apiRequest<{ id: string }>(`/organizations/${orgId}/projects`, {
        method: 'POST',
        token,
        body: {
          name: 'Treasury Vault Core',
          description: 'Upgradeable multi-chain protocol treasury vaults',
          repoUrl: 'https://github.com/aegis-defi/treasury-contracts',
          defaultChainId: 31337,
        },
      });

      const vaultReg = await apiRequest<{
        contract: { id: string };
        version: { id: string };
      }>(`/organizations/${orgId}/contracts`, {
        method: 'POST',
        token,
        body: {
          projectId: proj.id,
          chainId: 31337,
          name: 'VaultV1',
          address: '0x1000000000000000000000000000000000000001',
          version: '1.0.0',
          sourceCode: SAMPLE_VAULT_V1,
          proxyAddress: '0x1000000000000000000000000000000000000001',
          implementationAddress: '0x2000000000000000000000000000000000000001',
          gitCommitHash: '9c4e1a2f',
        },
      });

      const v2Ver = await apiRequest<{ id: string }>(
        `/organizations/${orgId}/contracts/${vaultReg.contract.id}/versions`,
        {
          method: 'POST',
          token,
          body: {
            version: '1.1.0',
            sourceCode: SAMPLE_VAULT_V2_COMPATIBLE,
            implementationAddress: '0x2000000000000000000000000000000000000002',
            gitCommitHash: 'b82f7d11',
          },
        },
      );

      const rel1 = await apiRequest<{ id: string }>(`/organizations/${orgId}/releases`, {
        method: 'POST',
        token,
        body: {
          contractId: vaultReg.contract.id,
          contractVersionId: vaultReg.version.id,
          version: '1.0.0',
        },
      });

      await apiRequest(`/organizations/${orgId}/releases`, {
        method: 'POST',
        token,
        body: {
          contractId: vaultReg.contract.id,
          contractVersionId: v2Ver.id,
          previousReleaseId: rel1.id,
          version: '1.1.0',
          notes: 'Adds withdrawalFeeBps safely at storage slot 3',
        },
      });

      const vulnReg = await apiRequest<{ contract: { id: string } }>(
        `/organizations/${orgId}/contracts`,
        {
          method: 'POST',
          token,
          body: {
            projectId: proj.id,
            chainId: 31337,
            name: 'VulnerableVault',
            address: '0x1000000000000000000000000000000000000099',
            version: '1.0.0',
            sourceCode: SAMPLE_VULNERABLE_VAULT,
            gitCommitHash: '7f02aa19',
          },
        },
      );

      await apiRequest(`/organizations/${orgId}/contracts/${vulnReg.contract.id}/scans`, {
        method: 'POST',
        token,
        body: {},
      });

      await apiRequest(`/organizations/${orgId}/monitoring/rules`, {
        method: 'POST',
        token,
        body: {
          contractId: vaultReg.contract.id,
          ruleType: 'proxy_upgrade',
          name: 'EIP-1967 Proxy Implementation Watch',
        },
      });

      setSession({
        accessToken: reg.accessToken,
        refreshToken: reg.refreshToken,
        activeOrgId: orgId,
        user: reg.user,
      });
      router.push('/dashboard');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to provision demo workspace');
    } finally {
      setBootstrapping(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#09090b] p-4">
      <div className="w-full max-w-md space-y-5">
        <div className="text-center">
          <Link href="/" className="mb-3 inline-flex justify-center" aria-label="ChainRelease Home">
            <ChainReleaseLogo size="lg" />
          </Link>
          <h1 className="text-xl font-semibold text-zinc-50">Sign in to ChainRelease</h1>
          <p className="mt-1 text-xs text-zinc-400">
            Secure Every Contract. Verify Every Release.
          </p>
        </div>

        <Card>
          <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
            {errorMsg && <ErrorBanner message={errorMsg} />}

            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-300">Work Email</label>
              <Input type="email" placeholder="security@protocol.io" {...register('email')} />
              {errors.email && (
                <p className="mt-1 text-xs text-rose-400">{errors.email.message}</p>
              )}
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-300">Password</label>
              <Input type="password" placeholder="••••••••" {...register('password')} />
              {errors.password && (
                <p className="mt-1 text-xs text-rose-400">{errors.password.message}</p>
              )}
            </div>

            <Button type="submit" className="w-full" loading={isSubmitting}>
              Sign In
            </Button>
          </form>

          <div className="my-4 flex items-center gap-3 text-xs text-zinc-500">
            <div className="h-px flex-1 bg-zinc-800" />
            <span>or</span>
            <div className="h-px flex-1 bg-zinc-800" />
          </div>

          <Button
            type="button"
            variant="secondary"
            className="w-full"
            loading={bootstrapping}
            onClick={launchDemoWorkspace}
          >
            <Sparkles className="h-4 w-4 text-emerald-400" />
            Provision Live Sample Workspace
          </Button>
          <p className="mt-2 text-center text-[11px] text-zinc-500">
            Compiles real Solidity contracts, triggers live security analysis, and initializes a release pipeline.
          </p>
        </Card>

        <p className="text-center text-xs text-zinc-400">
          Need an organization account?{' '}
          <Link href="/register" className="font-medium text-emerald-400 hover:underline">
            Create workspace
          </Link>
        </p>
      </div>
    </div>
  );
}
