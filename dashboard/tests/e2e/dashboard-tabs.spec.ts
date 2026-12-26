import { expect, test } from '@playwright/test';

// Verifies every implemented dashboard tab renders cleanly with zero console errors.
test('all dashboard tabs load accurate backend data without console errors', async ({ page }) => {
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  page.on('console', msg => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });
  page.on('pageerror', err => pageErrors.push(String(err)));

  const scanLoaded = page.waitForResponse(
    resp => resp.url().includes('/api/full-scan') && resp.status() === 200
  );
  await page.goto('/');
  await scanLoaded;

  // 1. Pipeline tab & live Neon badge
  await expect(page.locator('.db-status-pill')).toContainText('Neon Connected');
  await expect(page.getByRole('heading', { name: '4-Stage API Security Testing Pipeline' })).toBeVisible();
  await expect(page.getByText('Prioritized Remediation Recommendations')).toBeVisible();

  // 2. Vulnerabilities tab + severity filtering
  await page.getByRole('button', { name: /Vulnerabilities \(/ }).click();
  await expect(page.getByRole('heading', { name: /Correlated Security/ })).toBeVisible();
  await expect(page.locator('.finding-card').first()).toBeVisible();
  await page.getByRole('button', { name: /^HIGH/ }).click();
  await page.getByRole('button', { name: /^ALL/ }).click();

  // 3. API Inventory tab
  await page.getByRole('button', { name: /API Inventory \(/ }).click();
  await expect(page.getByRole('heading', { name: 'Normalized API Inventory' })).toBeVisible();
  await expect(page.locator('table')).toContainText('/users');
  await expect(page.locator('table')).toContainText('/admin/config');

  // 4. Contract Drift tab
  await page.getByRole('button', { name: 'Contract Drift' }).click();
  await expect(page.getByRole('heading', { name: /Version-Aware Contract Drift/ })).toBeVisible();
  await expect(page.locator('table')).toContainText('/legacy');
  await expect(page.locator('table')).toContainText('/users/{id}');

  // 5. Dependencies tab
  await page.getByRole('button', { name: /Dependencies \(/ }).click();
  await expect(page.getByRole('heading', { name: /API Operation Dependencies/ })).toBeVisible();

  // 6. Reconciliation tab
  await page.getByRole('button', { name: /Reconciliation \(/ }).click();
  await expect(page.getByRole('heading', { name: 'Specification vs Runtime Reconciliation' })).toBeVisible();

  // 7. Scan History tab
  await page.getByRole('button', { name: 'Scan History' }).click();
  await expect(page.getByRole('heading', { name: 'Historical Scan Reports' })).toBeVisible();
  await expect(page.locator('table tbody tr').first()).toBeVisible();

  // 8. API Key Vault tab (login screen cleanly displayed)
  await page.getByRole('button', { name: 'API Key Vault' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in to Vault' })).toBeVisible();

  expect(pageErrors).toEqual([]);
  expect(consoleErrors).toEqual([]);
});
