import React from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const apiRequestMock = vi.fn();
const setSessionMock = vi.fn();

const mockSession = {
  accessToken: 'tok-1',
  refreshToken: 'ref-1',
  activeOrgId: 'org-1',
  user: { id: 'user-1', email: 'alice@example.com', fullName: 'Alice Dev' },
};

vi.mock('@/components/app-shell', () => ({
  AppShell: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}));

vi.mock('@/components/providers', () => ({
  useAuth: () => ({
    session: mockSession,
    hydrated: true,
    setSession: setSessionMock,
    setActiveOrgId: vi.fn(),
    logout: vi.fn(),
  }),
}));

vi.mock('@/lib/api', () => ({
  apiRequest: (...args: unknown[]) => apiRequestMock(...args),
}));

import ProjectsPage from '../src/app/projects/page';
import ReleasesPage from '../src/app/releases/page';
import MonitoringPage from '../src/app/monitoring/page';
import SettingsPage from '../src/app/settings/page';
import ApiKeysPage from '../src/app/api-keys/page';

function renderWithQuery(ui: React.ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);
}

describe('ChainRelease Task 13 Frontend Pages', () => {
  beforeEach(() => {
    apiRequestMock.mockReset();
    setSessionMock.mockReset();
  });

  afterEach(() => {
    cleanup();
  });

  it('ProjectsPage supports editing and deleting with confirmation', async () => {
    apiRequestMock.mockImplementation(async (path: string, opts?: { method?: string }) => {
      if (path === '/organizations/org-1/projects' && !opts?.method) {
        return [
          {
            id: 'proj-1',
            name: 'Vault Core',
            slug: 'vault-core',
            description: 'Core treasury',
            repoUrl: 'https://github.com/org/vault',
            defaultChainId: 11155111,
            onchainProjectId: '0x' + '11'.repeat(32),
            createdAt: '2026-01-01T00:00:00Z',
          },
        ];
      }
      return { deleted: true };
    });

    renderWithQuery(<ProjectsPage />);
    expect(await screen.findByText('Vault Core')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Edit/i }));
    expect(screen.getByText(/Edit Project: Vault Core/i)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: /Save Changes/i }));

    await waitFor(() => {
      expect(apiRequestMock).toHaveBeenCalledWith(
        '/organizations/org-1/projects/proj-1',
        expect.objectContaining({ method: 'PATCH' }),
      );
    });

    fireEvent.click(screen.getByRole('button', { name: /^Delete$/i }));
    expect(screen.getByText(/This cannot be undone/i)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: /Confirm Delete/i }));

    await waitFor(() => {
      expect(apiRequestMock).toHaveBeenCalledWith(
        '/organizations/org-1/projects/proj-1',
        expect.objectContaining({ method: 'DELETE' }),
      );
    });
  });

  it('ReleasesPage verifies on-chain status and distinguishes VERIFIED_ONCHAIN vs SIMULATED', async () => {
    apiRequestMock.mockImplementation(async (path: string) => {
      if (path === '/organizations/org-1/contracts') {
        return [{ id: 'ctr-1', name: 'Vault', chainId: 11155111 }];
      }
      if (path === '/chains') {
        return [{ chainId: 11155111, name: 'Sepolia', explorerUrl: 'https://sepolia.etherscan.io' }];
      }
      if (path === '/organizations/org-1/releases') {
        return [
          {
            id: 'rel-1',
            contractId: 'ctr-1',
            contractVersionId: 'ver-1',
            version: '1.0.0',
            status: 'registered_onchain',
            requiredApprovals: 1,
            manifestHash: '0x' + 'aa'.repeat(32),
            riskClassification: 'safe',
            onchainTxHash: '0x' + 'bb'.repeat(32),
            onchainBlockNumber: 123456,
            onchainRegistryAddress: '0x1234000000000000000000000000000000005678',
            comparisonReport: {
              baselineVersion: null,
              targetVersion: '1.0.0',
              bytecodeChanged: false,
              executableBytecodeChanged: false,
              bytecodeSizeDeltaBytes: 0,
              storageLayoutChanged: false,
              storageChanges: [],
              roleChanges: [],
              overallRisk: 'safe',
              summary: 'Initial release',
            },
            manifest: {},
          },
        ];
      }
      if (path === '/organizations/org-1/releases/rel-1/verify-onchain') {
        return {
          verified: true,
          revoked: false,
          releaseKey: '0x' + 'cc'.repeat(32),
          manifestHash: '0x' + 'aa'.repeat(32),
          source: 'live_rpc',
          isSimulated: false,
          verificationStatus: 'VERIFIED_ONCHAIN',
        };
      }
      return [];
    });

    renderWithQuery(<ReleasesPage />);
    const verifyBtn = await screen.findByRole('button', { name: /Verify On-Chain/i });
    expect(screen.getByRole('link', { name: /Explorer/i }).getAttribute('href')).toContain(
      'https://sepolia.etherscan.io/tx/0x',
    );

    fireEvent.click(verifyBtn);
    expect(await screen.findByText(/Verification Status: VERIFIED_ONCHAIN/i)).toBeTruthy();
    expect(screen.getByText('live_rpc')).toBeTruthy();
  });

  it('MonitoringPage manages real monitoring rules without legacy simulatedEvent form', async () => {
    apiRequestMock.mockImplementation(async (path: string, opts?: { method?: string }) => {
      if (path === '/chains') return [{ chainId: 11155111, name: 'Sepolia', isTestnet: true }];
      if (path === '/organizations/org-1/contracts') return [{ id: 'ctr-1', name: 'Vault' }];
      if (path === '/organizations/org-1/monitoring/rules' && !opts?.method) {
        return [
          {
            id: 'rule-1',
            contractId: 'ctr-1',
            ruleType: 'proxy_upgrade',
            name: 'Watch Proxy Upgrades',
            isEnabled: true,
            lastCheckedBlock: 500,
            createdAt: '2026-01-01T00:00:00Z',
          },
        ];
      }
      if (path === '/organizations/org-1/monitoring/events') return [];
      return {};
    });

    renderWithQuery(<MonitoringPage />);
    expect(await screen.findByText('Watch Proxy Upgrades')).toBeTruthy();
    expect(screen.queryByText(/Evaluate Proxy Implementation Change Event/i)).toBeNull();

    fireEvent.change(screen.getByPlaceholderText(/Rule name/i), {
      target: { value: 'Watch Ownership' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Add Rule/i }));

    await waitFor(() => {
      expect(apiRequestMock).toHaveBeenCalledWith(
        '/organizations/org-1/monitoring/rules',
        expect.objectContaining({
          method: 'POST',
          body: expect.objectContaining({ name: 'Watch Ownership', contractId: 'ctr-1' }),
        }),
      );
    });

    fireEvent.click(screen.getByRole('button', { name: /Disable/i }));
    await waitFor(() => {
      expect(apiRequestMock).toHaveBeenCalledWith(
        '/organizations/org-1/monitoring/rules/rule-1',
        expect.objectContaining({ method: 'PATCH', body: { isEnabled: false } }),
      );
    });
  });

  it('SettingsPage updates profile, creates org, updates member roles, and marks billing unconfigured', async () => {
    apiRequestMock.mockImplementation(async (path: string, opts?: { method?: string }) => {
      if (path === '/users/me' && !opts?.method) {
        return { id: 'user-1', email: 'alice@example.com', fullName: 'Alice Dev' };
      }
      if (path === '/organizations/org-1') {
        return {
          organization: { id: 'org-1', name: 'Acme Org', slug: 'acme-org', planTier: 'free' },
          kpis: { activeProjects: 2, monitoredContracts: 3, totalScans: 5 },
        };
      }
      if (path === '/organizations/org-1/members') {
        return [{ id: 'mem-1', email: 'bob@example.com', fullName: 'Bob Reviewer', role: 'developer' }];
      }
      if (path === '/organizations/org-1/audit-logs') return [];
      if (path === '/organizations' && opts?.method === 'POST') {
        return { id: 'org-2', name: 'New DAO', slug: 'new-dao', planTier: 'free' };
      }
      if (path === '/users/me' && opts?.method === 'PATCH') {
        return { id: 'user-1', email: 'alice@example.com', fullName: 'Alice Updated' };
      }
      return {};
    });

    renderWithQuery(<SettingsPage />);
    expect(await screen.findByText('Bob Reviewer')).toBeTruthy();
    expect(screen.getByText(/Billing Not Configured/i)).toBeTruthy();
    expect(screen.queryByText(/Pro Workspace/i)).toBeNull();

    fireEvent.change(screen.getByLabelText('Role for bob@example.com'), {
      target: { value: 'reviewer' },
    });
    await waitFor(() => {
      expect(apiRequestMock).toHaveBeenCalledWith(
        '/organizations/org-1/members/mem-1',
        expect.objectContaining({ method: 'PATCH', body: { role: 'reviewer' } }),
      );
    });

    fireEvent.change(screen.getByPlaceholderText('Full Name'), {
      target: { value: 'Alice Updated' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Save Profile/i }));
    await waitFor(() => {
      expect(apiRequestMock).toHaveBeenCalledWith(
        '/users/me',
        expect.objectContaining({ method: 'PATCH', body: { fullName: 'Alice Updated' } }),
      );
    });

    fireEvent.change(screen.getByPlaceholderText('Acme Security DAO'), {
      target: { value: 'New DAO' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Create Org/i }));
    await waitFor(() => {
      expect(apiRequestMock).toHaveBeenCalledWith(
        '/organizations',
        expect.objectContaining({ method: 'POST', body: { name: 'New DAO' } }),
      );
    });
  });

  it('ApiKeysPage sends selected scopes and expiration when creating a key', async () => {
    apiRequestMock.mockImplementation(async (path: string, opts?: { method?: string }) => {
      if (path === '/organizations/org-1/api-keys' && !opts?.method) return [];
      if (path === '/organizations/org-1/api-keys' && opts?.method === 'POST') {
        return {
          id: 'key-1',
          name: 'CI Runner',
          keyPrefix: 'cr_live_abc',
          scopes: ['read', 'write', 'scan', 'release', 'monitor'],
          expiresAt: '2026-04-01T00:00:00Z',
          revokedAt: null,
          lastUsedAt: null,
          createdAt: '2026-01-01T00:00:00Z',
          secretKey: 'cr_live_secret_123',
        };
      }
      return {};
    });

    renderWithQuery(<ApiKeysPage />);
    fireEvent.change(screen.getByPlaceholderText(/GitHub Actions/i), {
      target: { value: 'CI Runner' },
    });
    fireEvent.click(screen.getByLabelText(/monitor/i));
    fireEvent.change(screen.getByLabelText('Key Expiration'), { target: { value: '30' } });
    fireEvent.click(screen.getByRole('button', { name: /Generate API Key/i }));

    await waitFor(() => {
      expect(apiRequestMock).toHaveBeenCalledWith(
        '/organizations/org-1/api-keys',
        expect.objectContaining({
          method: 'POST',
          body: {
            name: 'CI Runner',
            scopes: ['read', 'write', 'scan', 'release', 'monitor'],
            expiresInDays: 30,
          },
        }),
      );
    });
    expect(await screen.findByText('cr_live_secret_123')).toBeTruthy();
  });
});
