import React from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const apiRequestMock = vi.fn();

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
    setSession: vi.fn(),
    setActiveOrgId: vi.fn(),
    logout: vi.fn(),
  }),
}));

vi.mock('@/lib/api', () => ({
  apiRequest: (...args: unknown[]) => apiRequestMock(...args),
}));

import ContractsPage from '../src/app/contracts/page';
import MonitoringPage from '../src/app/monitoring/page';
import ReleasesPage from '../src/app/releases/page';
import SecurityPage from '../src/app/security/page';

function renderWithQuery(ui: React.ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);
}

describe('Task 16 — V1 Analysis, Compiler Settings, Release Approvals & Monitoring History Views', () => {
  beforeEach(() => {
    apiRequestMock.mockReset();
  });
  afterEach(() => {
    cleanup();
  });

  it('displays persisted release approvals and required count in ReleasesPage', async () => {
    apiRequestMock.mockImplementation(async (path: string) => {
      if (path === '/chains') return [];
      if (path === '/organizations/org-1/contracts') return [];
      if (path === '/organizations/org-1/releases') {
        return [
          {
            id: 'rel-1',
            contractId: 'c-1',
            contractVersionId: 'v-1',
            version: '1.2.0',
            status: 'pending_approval',
            requiredApprovals: 2,
            manifestHash: '0x' + 'ab'.repeat(32),
            riskClassification: 'review_required',
            onchainTxHash: null,
            onchainBlockNumber: null,
            comparisonReport: {
              baselineVersion: '1.1.0',
              targetVersion: '1.2.0',
              bytecodeChanged: true,
              executableBytecodeChanged: true,
              bytecodeSizeDeltaBytes: 120,
              storageLayoutChanged: false,
              storageChanges: [],
              roleChanges: [],
              overallRisk: 'review_required',
              summary: 'Bytecode updated safely.',
            },
            manifest: {
              approvals: [
                {
                  reviewerEmail: 'reviewer1@chainrelease.dev',
                  decision: 'approved',
                  decidedAt: '2026-11-24T06:00:00.000Z',
                },
              ],
            },
          },
        ];
      }
      return [];
    });

    renderWithQuery(<ReleasesPage />);
    expect(await screen.findByText(/Release Approvals \(1\/2 required\)/i)).toBeTruthy();
    expect(await screen.findByText('reviewer1@chainrelease.dev')).toBeTruthy();
  });

  it('displays compiler version and optimizer settings in ContractsPage', async () => {
    apiRequestMock.mockImplementation(async (path: string) => {
      if (path === '/organizations/org-1/projects') return [{ id: 'p-1', name: 'Core' }];
      if (path === '/organizations/org-1/contracts') {
        return [
          {
            id: 'c-1',
            projectId: 'p-1',
            chainId: 31337,
            name: 'TreasuryVault',
            address: '0x1111111111111111111111111111111111111111',
            isProxy: false,
            proxyType: 'none',
            implementationAddress: null,
            verificationStatus: 'verified',
            currentVersionId: 'v-1',
          },
        ];
      }
      if (path === '/organizations/org-1/contracts/c-1') {
        return {
          id: 'c-1',
          projectId: 'p-1',
          chainId: 31337,
          name: 'TreasuryVault',
          address: '0x1111111111111111111111111111111111111111',
          isProxy: false,
          proxyType: 'none',
          implementationAddress: null,
          verificationStatus: 'verified',
          currentVersionId: 'v-1',
          versions: [
            {
              id: 'v-1',
              version: '1.0.0',
              compilerVersion: '0.8.24',
              compilerSettings: { optimizer: { enabled: true, runs: 200 }, evmVersion: 'shanghai' },
              runtimeBytecodeHash: '0x' + '11'.repeat(32),
              storageLayoutHash: '0x' + '22'.repeat(32),
              storageLayout: { storage: [] },
              privilegedRoles: [],
              gitCommitHash: null,
              createdAt: '2026-11-24T06:00:00.000Z',
            },
          ],
        };
      }
      return [];
    });

    renderWithQuery(<ContractsPage />);
    expect(await screen.findByText('solc 0.8.24')).toBeTruthy();
    expect(await screen.findByText(/opt: on \(200 runs\) · evm: shanghai/i)).toBeTruthy();
  });

  it('displays monitoring history metadata and SecurityPage error banner cleanly', async () => {
    apiRequestMock.mockImplementation(async (path: string) => {
      if (path === '/chains') return [];
      if (path === '/organizations/org-1/contracts') return [{ id: 'c-1', name: 'Vault' }];
      if (path === '/organizations/org-1/monitoring/rules') {
        return [
          {
            id: 'r-1',
            contractId: 'c-1',
            ruleType: 'proxy_upgrade',
            name: 'Watch Proxy',
            isEnabled: true,
            lastCheckedBlock: 420,
            createdAt: '2026-11-24T06:00:00.000Z',
          },
        ];
      }
      if (path === '/organizations/org-1/monitoring/history') {
        return {
          rules: [
            {
              ruleId: 'r-1',
              contractId: 'c-1',
              chainId: 31337,
              ruleType: 'proxy_upgrade',
              name: 'Watch Proxy',
              isEnabled: true,
              lastCheckedBlock: 420,
              lastBlockHash: '0x' + 'cc'.repeat(32),
              lastPolledAt: '2026-11-24T06:05:00.000Z',
              lastError: 'RPC 429 rate limited',
              consecutiveFailures: 2,
              reorgCount: 1,
            },
          ],
          recentEvents: [],
        };
      }
      if (path === '/organizations/org-1/monitoring/events') return [];
      if (path === '/organizations/org-1/scans') {
        throw new Error('Scan service temporarily unavailable');
      }
      return [];
    });

    renderWithQuery(<MonitoringPage />);
    expect(await screen.findByText(/reorgs: 1/i)).toBeTruthy();
    expect(await screen.findByText(/Last RPC error: RPC 429 rate limited/i)).toBeTruthy();

    cleanup();
    renderWithQuery(<SecurityPage />);
    await waitFor(() => {
      expect(screen.getByText(/Scan service temporarily unavailable/i)).toBeTruthy();
    });
  });
});
