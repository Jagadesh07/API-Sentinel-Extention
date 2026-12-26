import { expect, test } from '@playwright/test';
import crypto from 'node:crypto';

// E2E-08 through E2E-12: Reveal + auto-clear timeout, edit, rotate, revoke, delete
test('vault key lifecycle: reveal timeout, edit, rotate, revoke, and delete', async ({ page }) => {
  test.setTimeout(120_000);
  const runId = crypto.randomBytes(4).toString('hex');
  const username = `e2e_pw_l_${runId}`;
  const password = `PwLifePass_${crypto.randomBytes(6).toString('hex')}!`;
  const initialSecret = `sk-syn_life_1_${crypto.randomBytes(8).toString('hex')}`;
  const rotatedSecret = `sk-syn_life_2_${crypto.randomBytes(8).toString('hex')}`;
  const initialName = `Life Key ${runId}`;
  const editedName = `Life Key Edited ${runId}`;

  await page.goto('/');
  await page.getByRole('button', { name: 'API Key Vault' }).click();

  // Register & sign in
  await page.getByRole('button', { name: 'Need an account?' }).click();
  await page.getByLabel('Username').fill(username);
  await page.getByLabel(/Password/).fill(password);
  await page.getByRole('button', { name: 'Create Account' }).click();
  await expect(page.getByText('Account created in database')).toBeVisible();

  await page.getByLabel('Username').fill(username);
  await page.getByLabel(/Password/).fill(password);
  await page.getByRole('button', { name: 'Sign In', exact: true }).click();
  await expect(page.getByText(`Signed in as ${username}`)).toBeVisible();

  // Import synthetic key
  await page.getByLabel('Provider').fill('SynthLife');
  await page.getByLabel('Key Name').fill(initialName);
  await page.getByLabel(/API Key Secret/).fill(initialSecret);
  await page.getByRole('button', { name: 'Encrypt and Save to Database' }).click();
  const keysTable = page.locator('table').first();
  await expect(keysTable).toContainText(initialName);

  // E2E-08: Reveal with password re-authentication + verify real 60s automatic clear
  page.once('dialog', d => d.accept(password));
  await keysTable.locator('tr', { hasText: initialName }).getByRole('button', { name: 'Reveal' }).click();
  await expect(page.locator('.revealed')).toContainText(initialSecret);
  await expect(page.locator('.revealed')).toHaveCount(0, { timeout: 65_000 });

  // E2E-09: Edit metadata
  await keysTable.locator('tr', { hasText: initialName }).getByRole('button', { name: 'Edit' }).click();
  const editForm = page.locator('.scan-box', { hasText: 'Edit API Key Metadata' });
  await editForm.getByLabel('Name').fill(editedName);
  await editForm.getByLabel('Environment').selectOption('staging');
  await editForm.getByRole('button', { name: 'Save Changes' }).click();
  await expect(keysTable).toContainText(editedName);
  await expect(keysTable.locator('tr', { hasText: editedName })).toContainText('staging');

  // E2E-10: Rotate stored credential (prompt supplies replacement for imported key)
  page.once('dialog', d => d.accept(rotatedSecret));
  await keysTable.locator('tr', { hasText: editedName }).getByRole('button', { name: 'Rotate' }).click();
  await expect(page.getByText(`Rotated "${editedName}" and committed to database.`)).toBeVisible();
  page.once('dialog', d => d.accept(password));
  await keysTable.locator('tr', { hasText: editedName }).getByRole('button', { name: 'Reveal' }).click();
  await expect(page.locator('.revealed')).toContainText(rotatedSecret);
  await page.getByRole('button', { name: 'Hide & Clear' }).click();

  // E2E-11: Revoke key (UI hides Reveal & Rotate, shows REVOKED badge)
  page.once('dialog', d => d.accept());
  await keysTable.locator('tr', { hasText: editedName }).getByRole('button', { name: 'Revoke' }).click();
  const rowAfterRevoke = keysTable.locator('tr', { hasText: editedName });
  await expect(rowAfterRevoke).toContainText('REVOKED');
  await expect(rowAfterRevoke.getByRole('button', { name: 'Reveal' })).toHaveCount(0);
  await expect(rowAfterRevoke.getByRole('button', { name: 'Rotate' })).toHaveCount(0);

  // E2E-12: Delete key permanently
  page.once('dialog', d => d.accept());
  await rowAfterRevoke.getByRole('button', { name: 'Delete' }).click();
  await expect(page.getByText(`Deleted "${editedName}" from database.`)).toBeVisible();
  await expect(page.locator('tr', { hasText: editedName })).toHaveCount(0);

  await page.getByRole('button', { name: 'Sign Out Vault' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in to Vault' })).toBeVisible();
});
