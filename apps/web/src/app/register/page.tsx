'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { apiRequest } from '@/lib/api';
import { ChainReleaseLogo } from '@/components/logo';
import { useAuth } from '@/components/providers';
import { Button, Card, ErrorBanner, Input } from '@/components/ui';

const registerFormSchema = z.object({
  fullName: z.string().min(2, 'Full name is required'),
  organizationName: z.string().min(2, 'Organization name is required'),
  email: z.string().email('Enter a valid email'),
  password: z.string().min(8, 'Password must be at least 8 characters'),
});

type RegisterFormValues = z.infer<typeof registerFormSchema>;

export default function RegisterPage() {
  const router = useRouter();
  const { setSession } = useAuth();
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<RegisterFormValues>({
    resolver: zodResolver(registerFormSchema),
  });

  const onSubmit = async (values: RegisterFormValues) => {
    setErrorMsg(null);
    try {
      const data = await apiRequest<{
        user: { id: string; email: string; fullName: string };
        organization: { id: string };
        accessToken: string;
        refreshToken: string;
      }>('/auth/register', {
        method: 'POST',
        body: values,
      });

      setSession({
        accessToken: data.accessToken,
        refreshToken: data.refreshToken,
        activeOrgId: data.organization.id,
        user: data.user,
      });
      router.push('/dashboard');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Registration failed');
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#09090b] p-4">
      <div className="w-full max-w-md space-y-5">
        <div className="text-center">
          <Link href="/" className="mb-3 inline-flex justify-center" aria-label="ChainRelease Home">
            <ChainReleaseLogo size="lg" />
          </Link>
          <h1 className="text-xl font-semibold text-zinc-50">Create ChainRelease Workspace</h1>
          <p className="mt-1 text-xs text-zinc-400">
            Multi-tenant smart contract release governance & security pipeline
          </p>
        </div>

        <Card>
          <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
            {errorMsg && <ErrorBanner message={errorMsg} />}

            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-300">Full Name</label>
              <Input placeholder="Alice Chen" {...register('fullName')} />
              {errors.fullName && (
                <p className="mt-1 text-xs text-rose-400">{errors.fullName.message}</p>
              )}
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-300">
                Organization Name
              </label>
              <Input placeholder="Aegis Protocol Labs" {...register('organizationName')} />
              {errors.organizationName && (
                <p className="mt-1 text-xs text-rose-400">{errors.organizationName.message}</p>
              )}
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-300">Work Email</label>
              <Input type="email" placeholder="alice@aegis.xyz" {...register('email')} />
              {errors.email && (
                <p className="mt-1 text-xs text-rose-400">{errors.email.message}</p>
              )}
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-300">Password</label>
              <Input type="password" placeholder="Min 8 characters" {...register('password')} />
              {errors.password && (
                <p className="mt-1 text-xs text-rose-400">{errors.password.message}</p>
              )}
            </div>

            <Button type="submit" className="w-full" loading={isSubmitting}>
              Create Organization & Continue
            </Button>
          </form>
        </Card>

        <p className="text-center text-xs text-zinc-400">
          Already registered?{' '}
          <Link href="/login" className="font-medium text-emerald-400 hover:underline">
            Sign in
          </Link>
        </p>
      </div>
    </div>
  );
}
