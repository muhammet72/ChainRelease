import { expect, test } from '@playwright/test';

test('provisions live workspace and navigates across core ChainRelease views', async ({ page }) => {
  await page.goto('/login');
  await expect(page.getByText('Sign in to ChainRelease')).toBeVisible();

  await page.getByRole('button', { name: /Provision Live Sample Workspace/i }).click();
  await page.waitForURL('**/dashboard', { timeout: 25000 });

  await expect(page.getByText('Release & Security Overview')).toBeVisible();
  await expect(page.getByText('Monitored Contracts')).toBeVisible();

  await page.getByRole('link', { name: 'Contracts' }).click();
  await page.waitForURL('**/contracts');
  await expect(page.getByText('VaultV1')).toBeVisible();

  await page.getByRole('link', { name: 'Security Analysis' }).click();
  await page.waitForURL('**/security');
  await expect(page.getByText(/cannot prove the absence/i)).toBeVisible();

  await page.getByRole('link', { name: 'Releases' }).click();
  await page.waitForURL('**/releases');
  await expect(page.getByText(/v1\.1\.0/)).toBeVisible();
});
