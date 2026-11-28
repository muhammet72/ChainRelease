import React from 'react';
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { Badge, Card, EmptyState, ErrorBanner, truncateHash } from '../src/components/ui';

describe('ChainRelease Web UI Components', () => {
  it('renders semantic badges, cards, error banners, and empty states cleanly', () => {
    render(
      <Card>
        <Badge tone="emerald">Verified Finding</Badge>
        <Badge tone="amber">Heuristic Warning</Badge>
        <ErrorBanner message="Compilation error detected" />
        <EmptyState title="No releases yet" description="Create a release manifest." />
      </Card>,
    );

    expect(screen.getByText('Verified Finding')).toBeTruthy();
    expect(screen.getByText('Heuristic Warning')).toBeTruthy();
    expect(screen.getByText('Compilation error detected')).toBeTruthy();
    expect(screen.getByText('No releases yet')).toBeTruthy();
  });

  it('truncates EVM addresses and manifest hashes deterministically', () => {
    const hash = '0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef';
    expect(truncateHash(hash)).toBe('0x12345678...abcdef');
    expect(truncateHash(null)).toBe('—');
  });
});
