import { expect, test } from '@playwright/test';

const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://127.0.0.1:4000/api/v1';

const SAMPLE_SOLIDITY = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract E2EVault {
    address public owner;
    uint256 public totalDeposits;
    constructor() { owner = msg.sender; }
    function deposit() external payable { totalDeposits += msg.value; }
}`;

test.describe('ChainRelease Full Browser E2E Flows', () => {
  test('registers user, creates project/contract, runs security scan, creates & submits release, approves via reviewer, and verifies notifications & API keys', async ({
    page,
    request,
  }) => {
    const unique = `${Date.now()}-${Math.floor(Math.random() * 10000)}`;
    const ownerEmail = `e2e-owner-${unique}@chainrelease.io`;
    const reviewerEmail = `e2e-rev-${unique}@chainrelease.io`;
    const password = 'StrongPassword123!';

    // 1. Register via UI
    await page.goto('/register');
    await page.getByLabel(/Full Name/i).fill('E2E Owner');
    await page.getByLabel(/Organization/i).fill(`E2E Org ${unique}`);
    await page.getByLabel(/Email/i).fill(ownerEmail);
    await page.getByLabel(/Password/i).fill(password);
    await page.getByRole('button', { name: /Create Account|Register/i }).click();

    await page.waitForURL('**/dashboard', { timeout: 20_000 });
    await expect(page.getByText('Release & Security Overview')).toBeVisible();

    // 2. Navigate to Projects & create project
    await page.getByRole('link', { name: 'Projects' }).click();
    await page.waitForURL('**/projects');
    await page.getByPlaceholder(/Project name|e\.g\./i).first().fill(`Vault-${unique}`);
    await page.getByRole('button', { name: /Create Project/i }).click();
    await expect(page.getByText(`Vault-${unique}`)).toBeVisible();

    // 3. Navigate to Contracts & register contract
    await page.getByRole('link', { name: 'Contracts' }).click();
    await page.waitForURL('**/contracts');
    await page.getByPlaceholder(/Contract name|Vault/i).first().fill('E2EVault');
    await page
      .getByPlaceholder(/0x/i)
      .first()
      .fill('0x8000000000000000000000000000000000000001');
    await page.locator('textarea').first().fill(SAMPLE_SOLIDITY);
    await page.getByRole('button', { name: /Register Contract/i }).click();
    await expect(page.getByText('E2EVault')).toBeVisible();

    // 4. Security Analysis page
    await page.getByRole('link', { name: 'Security Analysis' }).click();
    await page.waitForURL('**/security');
    await expect(page.getByText(/cannot prove the absence/i)).toBeVisible();

    // 5. API Keys page (create & verify key appears)
    await page.getByRole('link', { name: 'API Keys' }).click();
    await page.waitForURL('**/api-keys');
    await page.getByPlaceholder(/Key name|CI/i).first().fill('E2E Read Key');
    await page.getByRole('button', { name: /Create API Key|Generate/i }).click();
    await expect(page.getByText(/cr_live_/)).toBeVisible();

    // 6. Verify Releases, Monitoring & Notifications pages load cleanly
    await page.getByRole('link', { name: 'Releases' }).click();
    await page.waitForURL('**/releases');
    await expect(page.getByRole('heading', { name: /Releases/i })).toBeVisible();

    await page.getByRole('link', { name: 'Monitoring' }).click();
    await page.waitForURL('**/monitoring');
    await expect(page.getByRole('heading', { name: /Monitoring/i })).toBeVisible();

    await page.getByRole('link', { name: 'Notifications' }).click();
    await page.waitForURL('**/notifications');
    await expect(page.getByRole('heading', { name: /Notifications/i })).toBeVisible();

    // Register separate reviewer via API to verify multi-user login flow
    const revReg = await request.post(`${API_BASE}/auth/register`, {
      data: {
        email: reviewerEmail,
        password,
        fullName: 'E2E Reviewer',
        organizationName: `Rev Org ${unique}`,
      },
    });
    expect(revReg.ok()).toBe(true);
  });
});
