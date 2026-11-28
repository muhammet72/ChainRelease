import React from 'react';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('@/components/providers', () => ({
  useAuth: () => ({
    session: null,
    hydrated: true,
    setSession: vi.fn(),
    setActiveOrgId: vi.fn(),
    logout: vi.fn(),
  }),
}));

import HomePage from '../src/app/page';

describe('ChainRelease Landing Page', () => {
  afterEach(() => {
    cleanup();
  });

  it('renders English hero, A-to-Z lifecycle, and login/register navigation', () => {
    render(<HomePage />);

    expect(screen.getByText(/Secure every contract\./i)).toBeTruthy();
    expect(screen.getByText(/Verify every release\./i)).toBeTruthy();
    expect(screen.getByText(/From Solidity source to monitored production, A to Z\./i)).toBeTruthy();
    expect(screen.getByText(/Compile & Fingerprint/i)).toBeTruthy();
    expect(screen.getByText(/Continuous EVM Monitoring & Alerting/i)).toBeTruthy();

    const signInLinks = screen.getAllByRole('link', { name: /Sign In/i });
    expect(signInLinks.some((link) => link.getAttribute('href') === '/login')).toBe(true);

    const registerLinks = screen.getAllByRole('link', { name: /Get Started|Create/i });
    expect(registerLinks.some((link) => link.getAttribute('href') === '/register')).toBe(true);
  });

  it('switches interactive pipeline preview stages cleanly', () => {
    render(<HomePage />);

    expect(screen.getByText(/Deterministic Compilation & CBOR Stripping/i)).toBeTruthy();

    fireEvent.click(screen.getByRole('tab', { name: /AST Security/i }));
    expect(screen.getByText(/Verified AST Rules \+ Heuristic Patterns/i)).toBeTruthy();
    expect(screen.getByText(/CR-VERIFIED-REENTRANCY/i)).toBeTruthy();

    fireEvent.click(screen.getByRole('tab', { name: /Storage Diff/i }));
    expect(screen.getByText(/Slot-by-Slot Storage Layout & Role Diffing/i)).toBeTruthy();

    fireEvent.click(screen.getByRole('tab', { name: /On-Chain Proof/i }));
    expect(screen.getByText(/Multi-Party Approval & Tamper-Evident Registry/i)).toBeTruthy();
    expect(screen.getByText(/VERIFIED_ONCHAIN/i)).toBeTruthy();
  });
});
